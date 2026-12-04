/* SPDX-License-Identifier: BSD-3-Clause */
#include <stddef.h>
#include <limits.h>
#include <string.h>
#include <opencca_gpu.h>
#include <opencca_gpu_lease.h>

static const void *owner;
static enum opencca_gpu_state state = OPENCCA_GPU_OFF;
static enum opencca_gpu_state resume_state;
static unsigned long pending_frequency;
static unsigned long service_endpoint_id;
/* Sticky even on a failed handoff: a normal reset/claim must not restore
 * authority after only part of the MMIO revocation has completed.
 */
static bool mediated;

struct native_context {
	const void *owner;
	enum opencca_gpu_native_phase phase;
	uint32_t epoch;
	uint32_t resumed_from;
	bool state_lost;
};

static struct native_context native_contexts[OPENCCA_GPU_NATIVE_CONTEXTS];
static struct opencca_gpu_native_result native_statistics;
static uint32_t native_epoch;
static uint64_t (*native_clock)(void);

static struct native_context *native_find(const void *candidate)
{
	if (candidate == NULL)
		return NULL;
	for (unsigned int i = 0; i < OPENCCA_GPU_NATIVE_CONTEXTS; i++) {
		if (native_contexts[i].owner == candidate)
			return &native_contexts[i];
	}
	return NULL;
}

static void native_retire(struct native_context *context)
{
	(void)opencca_gpu_lease_release_owner(context->owner);
	memset(context, 0, sizeof(*context));
	native_statistics.contexts--;
}

bool opencca_gpu_mmio_grant(const void *candidate)
{
	if (candidate == NULL)
		return false;
	if (state == OPENCCA_GPU_UNOWNED) {
		/* Parked contexts can acquire only through epoch-checked RESUME. */
		if (native_statistics.contexts != 0U)
			return false;
		owner = candidate;
		state = OPENCCA_GPU_DESIGNATED;
		service_endpoint_id = 0UL;
		return true;
	}
	return opencca_gpu_mmio_allowed(candidate);
}

bool opencca_gpu_mmio_allowed(const void *candidate)
{
	return candidate != NULL && candidate == owner && !mediated &&
	       (state == OPENCCA_GPU_DESIGNATED ||
		state == OPENCCA_GPU_RUNNING);
}

bool opencca_gpu_mmio_running(const void *candidate)
{
	return candidate != NULL && candidate == owner && !mediated &&
	       state == OPENCCA_GPU_RUNNING;
}

bool opencca_gpu_service_running(const void *candidate,
				 unsigned long endpoint_id)
{
	return candidate != NULL && candidate == owner && endpoint_id != 0UL &&
	       endpoint_id == service_endpoint_id &&
	       (state == OPENCCA_GPU_RUNNING || state == OPENCCA_GPU_MEDIATED);
}

bool opencca_gpu_service_isolated(const void *candidate,
				  unsigned long endpoint_id)
{
	return candidate != NULL && candidate == owner && endpoint_id != 0UL &&
	       endpoint_id == service_endpoint_id && mediated &&
	       state == OPENCCA_GPU_MEDIATED;
}

bool opencca_gpu_service_isolate(const struct opencca_gpu_ops *ops,
				 const void *candidate,
				 unsigned long endpoint_id)
{
	if (native_statistics.contexts != 0U)
		return false;
	if (candidate == NULL || candidate != owner || ops == NULL ||
	    ops->revoke_mmio == NULL || ops->reset == NULL ||
	    endpoint_id == 0UL || endpoint_id != service_endpoint_id)
		return false;
	if (opencca_gpu_service_isolated(candidate, endpoint_id))
		return true;
	if (state != OPENCCA_GPU_RUNNING &&
	    !(mediated && state == OPENCCA_GPU_QUARANTINED))
		return false;

	/* Revoke before reset and before releasing any old DMA references. Both
	 * the new-mapping policy and claim path fail closed during the callbacks.
	 */
	mediated = true;
	state = OPENCCA_GPU_QUARANTINED;
	if (!ops->revoke_mmio(owner))
		return false;
	state = OPENCCA_GPU_RESETTING;
	if (!ops->reset(false)) {
		state = OPENCCA_GPU_QUARANTINED;
		return false;
	}
	(void)opencca_gpu_lease_release_owner(owner);
	state = OPENCCA_GPU_MEDIATED;
	return true;
}

void opencca_gpu_service_invalidate(const void *candidate)
{
	struct native_context *context = native_find(candidate);

	if (candidate == NULL || candidate != owner)
		return;
	service_endpoint_id = 0UL;
	if (context != NULL) {
		context->state_lost = true;
		context->phase = OPENCCA_GPU_NATIVE_UNCERTAIN;
		state = OPENCCA_GPU_QUARANTINED;
		pending_frequency = 0UL;
		return;
	}
	if (state == OPENCCA_GPU_REVOKED || state == OPENCCA_GPU_DESTROYING ||
	    state == OPENCCA_GPU_OFF)
		return;
	mediated = true;
	state = OPENCCA_GPU_QUARANTINED;
	pending_frequency = 0UL;
}

bool opencca_gpu_mapping_allowed(const void *candidate, unsigned long ipa,
				 unsigned long pa, unsigned long size,
				 unsigned long shared_base)
{
	unsigned long gpu_ipa = shared_base | OPENCCA_GPU_MMIO_BASE;
	bool physical_overlap, alias_overlap;

	if (size == 0UL || size > ULONG_MAX - pa || size > ULONG_MAX - ipa)
		return false;
	physical_overlap = pa < OPENCCA_GPU_MMIO_BASE + OPENCCA_GPU_MMIO_SIZE &&
			   OPENCCA_GPU_MMIO_BASE < pa + size;
	alias_overlap = ipa < gpu_ipa + OPENCCA_GPU_MMIO_SIZE &&
			gpu_ipa < ipa + size;
	if (!physical_overlap && !alias_overlap)
		return true;
	return pa == OPENCCA_GPU_MMIO_BASE && size == OPENCCA_GPU_MMIO_SIZE &&
	       ipa == gpu_ipa && opencca_gpu_mmio_allowed(candidate);
}

bool opencca_gpu_claim(const void *caller, unsigned long endpoint_id)
{
	if (endpoint_id == 0UL || !opencca_gpu_mmio_allowed(caller))
		return false;
	service_endpoint_id = endpoint_id;
	state = OPENCCA_GPU_RUNNING;
	return true;
}

static bool reset(const struct opencca_gpu_ops *ops, bool preserve_irqs)
{
	enum opencca_gpu_state previous = state;
	uint64_t start = 0U;
	bool completed;

	if (state == OPENCCA_GPU_POWERING || state == OPENCCA_GPU_DESTROYING ||
	    state == OPENCCA_GPU_OFF)
		return false;
	state = OPENCCA_GPU_RESETTING;
	if (native_statistics.contexts != 0U)
		start = native_clock();
	completed = ops->reset(preserve_irqs);
	if (native_statistics.contexts != 0U) {
		native_statistics.reset_ns += native_clock() - start;
		native_statistics.resets++;
	}
	if (!completed) {
		state = OPENCCA_GPU_QUARANTINED;
		return false;
	}
	/* A quarantined owner must claim again after successful recovery. */
	state = previous == OPENCCA_GPU_QUARANTINED && !mediated ?
			(owner == NULL ? OPENCCA_GPU_UNOWNED :
					 OPENCCA_GPU_DESIGNATED) :
			previous;
	return true;
}

bool opencca_gpu_control(const struct opencca_gpu_ops *ops, const void *caller,
			 unsigned long operation, unsigned long argument,
			 unsigned long error)
{
	/* Legacy teardown must not retire backing retained by the native
	 * context protocol. Its own PARK/RECOVER performs trusted reset directly.
	 */
	if (native_statistics.contexts != 0U &&
	    (operation == OPENCCA_GPU_RELEASE || operation == OPENCCA_GPU_POWER_OFF ||
	     operation == OPENCCA_GPU_OPP_BEGIN ||
	     (operation == OPENCCA_GPU_RESET && caller == NULL)))
		return false;
	if (operation != OPENCCA_GPU_POWER_ON &&
	    operation != OPENCCA_GPU_STATUS &&
	    (ops == NULL || ops->reset == NULL || ops->revoke_mmio == NULL ||
	     ops->opp_valid == NULL))
		return false;
	/* A Realm can only reset its own claimed device. It cannot use board
	 * PM, designate a different owner, or reclaim any physical pages.
	 */
	if (caller != NULL && (operation != OPENCCA_GPU_RESET ||
			       !opencca_gpu_mmio_running(caller)))
		return false;
	switch (operation) {
	case OPENCCA_GPU_RESET:
		return argument == 0UL && error == 0UL &&
		       reset(ops, caller != NULL);
	case OPENCCA_GPU_RELEASE:
		if (argument != 0UL || error != 0UL)
			return false;
		if (state == OPENCCA_GPU_REVOKED)
			return true;
		if (state == OPENCCA_GPU_POWERING ||
		    state == OPENCCA_GPU_DESTROYING || state == OPENCCA_GPU_OFF)
			return false;
		/* Remove the CPU's MMIO access before stopping DMA; only a verified
		 * reset makes the old backing pages eligible for reclamation.
		 */
		if (owner != NULL && !ops->revoke_mmio(owner))
			return false;
		if (!reset(ops, false))
			return false;
		if (owner != NULL) {
			(void)opencca_gpu_lease_release_owner(owner);
			state = OPENCCA_GPU_REVOKED;
		}
		return true;
	case OPENCCA_GPU_OPP_BEGIN:
		if (error != 0UL || !ops->opp_valid(argument) ||
		    (state != OPENCCA_GPU_UNOWNED &&
		     state != OPENCCA_GPU_DESIGNATED &&
		     state != OPENCCA_GPU_RUNNING &&
		     state != OPENCCA_GPU_REVOKED && state != OPENCCA_GPU_OFF))
			return false;
		resume_state = state;
		pending_frequency = argument;
		state = OPENCCA_GPU_POWERING;
		return true;
	case OPENCCA_GPU_OPP_END:
		if (state != OPENCCA_GPU_POWERING ||
		    argument != pending_frequency)
			return false;
		state = error == 0UL ? resume_state : OPENCCA_GPU_QUARANTINED;
		pending_frequency = 0UL;
		return true;
	case OPENCCA_GPU_STATUS:
		return argument == 0UL && error == 0UL;
	case OPENCCA_GPU_POWER_OFF:
		if (argument != 0UL || error != 0UL || owner != NULL ||
		    state != OPENCCA_GPU_UNOWNED || !reset(ops, false))
			return false;
		service_endpoint_id = 0UL;
		state = OPENCCA_GPU_OFF;
		return true;
	case OPENCCA_GPU_POWER_ON:
		if (argument != 0UL || error != 0UL || owner != NULL ||
		    (state != OPENCCA_GPU_OFF && state != OPENCCA_GPU_UNOWNED))
			return false;
		state = OPENCCA_GPU_UNOWNED;
		return true;
	default:
		return false;
	}
}

enum opencca_gpu_state opencca_gpu_state(void)
{
	return state;
}

void opencca_gpu_mmio_release(const void *candidate)
{
	if (candidate != owner || state != OPENCCA_GPU_DESTROYING)
		return;
	owner = NULL;
	mediated = false;
	service_endpoint_id = 0UL;
	state = OPENCCA_GPU_UNOWNED;
}

bool opencca_gpu_pm_destroy_begin(const void *candidate)
{
	struct native_context *context = native_find(candidate);

	if (context != NULL) {
		if (context->phase != OPENCCA_GPU_NATIVE_PARKED)
			return false;
		native_retire(context);
	}
	if (candidate != owner)
		return true;
	if (state != OPENCCA_GPU_REVOKED)
		return false;
	state = OPENCCA_GPU_DESTROYING;
	return true;
}

static bool native_inspect(const struct opencca_gpu_native_ops *ops, bool full)
{
	uint64_t start = ops->clock_ns();
	bool accepted = ops->inspect(full);

	native_statistics.check_ns += ops->clock_ns() - start;
	if (full)
		native_statistics.full_checks++;
	else
		native_statistics.minimum_checks++;
	return accepted;
}

static bool native_reset(const struct opencca_gpu_native_ops *ops)
{
	uint64_t start = ops->clock_ns();
	bool accepted = ops->device->reset(false);

	native_statistics.reset_ns += ops->clock_ns() - start;
	native_statistics.resets++;
	return accepted;
}

static enum opencca_gpu_native_status
native_park(const struct opencca_gpu_native_ops *ops,
	    struct native_context *context, bool recover)
{
	bool reset_required = recover || context->state_lost;
	bool accepted;
	uint64_t start;

	if (context->owner != owner || mediated ||
	    (context->phase != OPENCCA_GPU_NATIVE_ACTIVE &&
	     !(recover && context->phase == OPENCCA_GPU_NATIVE_UNCERTAIN)))
		return OPENCCA_GPU_NATIVE_BUSY;
	/* No new raw access can be granted after this point, even on failure. */
	context->phase = OPENCCA_GPU_NATIVE_UNCERTAIN;
	state = OPENCCA_GPU_QUARANTINED;
	start = ops->clock_ns();
	accepted = ops->device->revoke_mmio(context->owner);
	native_statistics.revoke_ns += ops->clock_ns() - start;
	if (!accepted)
		return OPENCCA_GPU_NATIVE_QUARANTINED;
	if (recover)
		native_statistics.recoveries++;
	context->state_lost |= recover;

	/* Mandatory checks are independent of the full-audit interval. */
	if (!native_inspect(ops, false)) {
		reset_required = true;
		context->state_lost = true;
	} else {
		start = ops->clock_ns();
		accepted = ops->drain();
		native_statistics.drain_ns += ops->clock_ns() - start;
		if (!accepted) {
			reset_required = true;
			context->state_lost = true;
		}
	}
	if (reset_required || native_statistics.handoffs == 0U ||
	    (native_statistics.handoffs + 1U) % native_statistics.check_interval == 0U) {
		if (!native_inspect(ops, true)) {
			reset_required = true;
			context->state_lost = true;
		}
	}
	if ((native_statistics.handoffs + 1U) % native_statistics.reset_interval == 0U)
		reset_required = true;
	if (reset_required && (!native_reset(ops) || !native_inspect(ops, false)))
		return OPENCCA_GPU_NATIVE_QUARANTINED;

	/* Leases stay busy across PARK and every subsequent owner transition. */
	context->phase = OPENCCA_GPU_NATIVE_PARKED;
	owner = NULL;
	service_endpoint_id = 0UL;
	state = OPENCCA_GPU_UNOWNED;
	native_statistics.handoffs++;
	return OPENCCA_GPU_NATIVE_SUCCESS;
}

void opencca_gpu_native_context(const struct opencca_gpu_native_ops *ops,
			       const void *candidate,
			       enum opencca_gpu_native_action action,
			       uint32_t epoch, unsigned int check_interval,
			       unsigned int reset_interval,
			       struct opencca_gpu_native_result *result)
{
	struct native_context *context = native_find(candidate);
	enum opencca_gpu_native_status status = OPENCCA_GPU_NATIVE_INVALID;

	if (result == NULL)
		return;
	if (ops == NULL || ops->device == NULL || ops->device->reset == NULL ||
	    ops->device->revoke_mmio == NULL || ops->inspect == NULL || ops->drain == NULL ||
	    ops->clock_ns == NULL) {
		status = OPENCCA_GPU_NATIVE_UNSUPPORTED;
		goto out;
	}
	if (candidate == NULL || mediated || action > OPENCCA_GPU_NATIVE_RECOVER)
		goto out;
	if (action == OPENCCA_GPU_NATIVE_CREATE) {
		if (epoch != 0U || check_interval == 0U || check_interval > 255U ||
		    reset_interval == 0U || reset_interval > 255U)
			goto out;
		if (native_statistics.contexts != 0U &&
		    (check_interval != native_statistics.check_interval ||
		     reset_interval != native_statistics.reset_interval))
			goto out;
		if (context != NULL) {
			status = OPENCCA_GPU_NATIVE_SUCCESS;
			goto out;
		}
		if (native_statistics.contexts == 0U &&
		    (owner != NULL || state != OPENCCA_GPU_UNOWNED)) {
			status = OPENCCA_GPU_NATIVE_BUSY;
			goto out;
		}
		if (native_epoch == UINT32_MAX) {
			status = OPENCCA_GPU_NATIVE_EXHAUSTED;
			goto out;
		}
		for (unsigned int i = 0; i < OPENCCA_GPU_NATIVE_CONTEXTS; i++) {
			if (native_contexts[i].owner == NULL) {
				context = &native_contexts[i];
				break;
			}
		}
		if (context == NULL) {
			status = OPENCCA_GPU_NATIVE_BUSY;
			goto out;
		}
		if (native_statistics.contexts == 0U) {
			memset(&native_statistics, 0, sizeof(native_statistics));
			native_clock = ops->clock_ns;
			native_statistics.check_interval = check_interval;
			native_statistics.reset_interval = reset_interval;
			/* Establish a known initial device state before any retained
			 * session is admitted. Failure creates no context or epoch.
			 */
			state = OPENCCA_GPU_RESETTING;
			if (!native_reset(ops)) {
				state = OPENCCA_GPU_QUARANTINED;
				status = OPENCCA_GPU_NATIVE_QUARANTINED;
				goto out;
			}
			state = OPENCCA_GPU_UNOWNED;
		}
		context->owner = candidate;
		context->epoch = ++native_epoch;
		context->phase = OPENCCA_GPU_NATIVE_PARKED;
		native_statistics.contexts++;
		status = OPENCCA_GPU_NATIVE_SUCCESS;
		goto out;
	}
	if (context == NULL || check_interval != 0U || reset_interval != 0U)
		goto out;
	/* Read-current is explicitly non-mutating, for recovery after a lost
	 * reply and for the Realm to authenticate its own grant generation.
	 */
	if (action == OPENCCA_GPU_NATIVE_QUERY && epoch == 0U) {
		status = OPENCCA_GPU_NATIVE_SUCCESS;
		goto out;
	}
	if (action == OPENCCA_GPU_NATIVE_RESUME && context->state_lost) {
		status = OPENCCA_GPU_NATIVE_QUARANTINED;
		goto out;
	}
	/* A retried RESUME may carry the previous parked epoch after its first
	 * reply was lost. It cannot switch owners or mint another generation.
	 */
	if (action == OPENCCA_GPU_NATIVE_RESUME &&
	    context->phase == OPENCCA_GPU_NATIVE_ACTIVE && owner == candidate &&
	    (epoch == context->resumed_from || epoch == context->epoch)) {
		status = OPENCCA_GPU_NATIVE_SUCCESS;
		goto out;
	}
	if (epoch != context->epoch) {
		status = OPENCCA_GPU_NATIVE_STALE;
		goto out;
	}
	switch (action) {
	case OPENCCA_GPU_NATIVE_RESUME:
		if (context->phase != OPENCCA_GPU_NATIVE_PARKED || owner != NULL ||
		    state != OPENCCA_GPU_UNOWNED) {
			status = OPENCCA_GPU_NATIVE_BUSY;
			break;
		}
		if (native_epoch == UINT32_MAX) {
			status = OPENCCA_GPU_NATIVE_EXHAUSTED;
			break;
		}
		context->resumed_from = epoch;
		context->epoch = ++native_epoch;
		context->phase = OPENCCA_GPU_NATIVE_ACTIVE;
		owner = candidate;
		service_endpoint_id = 0UL;
		state = OPENCCA_GPU_DESIGNATED;
		status = OPENCCA_GPU_NATIVE_SUCCESS;
		break;
	case OPENCCA_GPU_NATIVE_PARK:
		if (context->phase == OPENCCA_GPU_NATIVE_PARKED)
			status = OPENCCA_GPU_NATIVE_SUCCESS;
		else
			status = native_park(ops, context, false);
		break;
	case OPENCCA_GPU_NATIVE_RECOVER:
		status = native_park(ops, context, true);
		break;
	case OPENCCA_GPU_NATIVE_RETIRE:
		if (context->phase != OPENCCA_GPU_NATIVE_PARKED) {
			status = OPENCCA_GPU_NATIVE_BUSY;
			break;
		}
		native_retire(context);
		context = NULL;
		status = OPENCCA_GPU_NATIVE_SUCCESS;
		break;
	case OPENCCA_GPU_NATIVE_QUERY:
		status = OPENCCA_GPU_NATIVE_SUCCESS;
		break;
	default:
		break;
	}
out:
	*result = native_statistics;
	result->status = status;
	result->phase = context != NULL ? context->phase : OPENCCA_GPU_NATIVE_UNUSED;
	result->epoch = context != NULL ? context->epoch : 0U;
	result->state_lost = context != NULL && context->state_lost;
}

bool opencca_gpu_native_fault(const void *candidate, uint32_t epoch)
{
	struct native_context *context = native_find(candidate);

	if (context == NULL || context->epoch != epoch || owner != candidate ||
	    context->phase != OPENCCA_GPU_NATIVE_ACTIVE ||
	    !opencca_gpu_mmio_running(candidate))
		return false;
	context->state_lost = true;
	if (native_statistics.faults != UINT64_MAX)
		native_statistics.faults++;
	return true;
}

unsigned int opencca_gpu_native_count(void)
{
	return native_statistics.contexts;
}
