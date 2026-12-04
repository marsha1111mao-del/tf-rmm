/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright TF-RMM Contributors.
 */
#include <arch_helpers.h>
#include <buffer.h>
#include <cpuid.h>
#include <debug.h>
#include <granule.h>
#include <limits.h>
#include <opencca_gpu_lease.h>
#include <opencca_gpu_irq.h>
#include <opencca_gpu_private.h>
#include <opencca_gpu_role.h>
#include <opencca_iommu.h>
#include <realm.h>
#include <rsi-handler.h>
#include <smc-rsi.h>
#include <smc-rmi.h>
#include <smc-handler.h>
#include <spinlock.h>
#include <string.h>
#include <xshm_endpoint.h>
#include <xshm_runtime.h>

#define OPENCCA_GPA_TO_HPA_MAX_ENTRIES (GRANULE_SIZE / sizeof(unsigned long))
_Static_assert(OPENCCA_GPA_TO_HPA_MAX_ENTRIES == OPENCCA_GPU_LEASE_BATCH,
	       "GPU batch must fit in one granule");

static spinlock_t opencca_gpu_mappings_lock;
/* A synchronous RSI cannot re-enter on the same CPU. Keep the bounded batch
 * private without consuming a granule-sized chunk of the RMM stack.
 */
static unsigned long gpu_batch[MAX_CPUS][OPENCCA_GPU_LEASE_BATCH];

static const unsigned char host_dma_guard_owner;

unsigned long smc_opencca_dma_guard(unsigned long op, unsigned long domain,
				    unsigned long iova, unsigned long pa,
				    unsigned long size)
{
	bool accepted = false;
	const void *mapping_owner = &host_dma_guard_owner;

	/* The legacy Host-cookie ABI must never release registrations owned
	 * by the managed-table service, even if Host knows its public handle.
	 */
	if (opencca_iommu_secure_handle(domain))
		return RMI_ERROR_INPUT;

	/* RMI mutations are serialized by xshm_policy_lock. Keep all delegated
	 * Realm pages protected, including BOs not currently mapped by the GPU.
	 * MMIO/non-DRAM DMA mappings require a separately authorized interface.
	 */
	if (op == 1UL) {
		if (size == 0UL || size > OPENCCA_DMA_MAP_MAX_SIZE ||
		    ((pa | size) & (GRANULE_SIZE - 1UL)) != 0UL ||
		    size > ULONG_MAX - pa)
			return RMI_ERROR_INPUT;
		for (unsigned long offset = 0UL; offset < size;
		     offset += GRANULE_SIZE) {
			struct granule *g = find_lock_granule(pa + offset,
							      GRANULE_STATE_NS);

			if (g == NULL)
				return RMI_ERROR_INPUT;
			granule_unlock(g);
		}
	}
	spinlock_acquire(&opencca_gpu_mappings_lock);
	if (op == 1UL)
		accepted = opencca_dma_map_acquire(mapping_owner, mapping_owner, domain, iova,
						   pa, size);
	else if (op == 2UL && pa == 0UL)
		accepted = opencca_dma_map_release(mapping_owner, domain,
						   iova, size);
	spinlock_release(&opencca_gpu_mappings_lock);
	return accepted ? RMI_SUCCESS : RMI_ERROR_INPUT;
}

bool opencca_gpu_dma_busy(unsigned long pa, unsigned long size)
{
	bool busy;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	busy = opencca_dma_map_overlaps(pa, size);
	spinlock_release(&opencca_gpu_mappings_lock);
	return busy;
}

bool opencca_gpu_page_busy(unsigned long hpa)
{
	bool busy;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	busy = opencca_gpu_lease_page_busy(hpa) ||
	       opencca_dma_map_overlaps(hpa, GRANULE_SIZE);
	spinlock_release(&opencca_gpu_mappings_lock);
	return busy;
}

bool opencca_gpu_page_busy_reason(unsigned long hpa,
				  unsigned long reason[4])
{
	bool busy;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	busy = opencca_gpu_busy_reason_locked(hpa, reason);
	spinlock_release(&opencca_gpu_mappings_lock);
	return busy;
}

bool opencca_gpu_dma_reserve(const void *memory_owner,
			     const void *domain_owner, unsigned long domain,
			     unsigned long iova, unsigned long pa,
			     unsigned long size)
{
	bool accepted;

	/* Host-owned NS translations still have a stable non-Realm owner. They
	 * can never be bulk-released by a dead Realm reclaim.
	 */
	if (memory_owner == NULL)
		memory_owner = &host_dma_guard_owner;
	if (domain_owner == NULL)
		domain_owner = &host_dma_guard_owner;
	spinlock_acquire(&opencca_gpu_mappings_lock);
	accepted = opencca_dma_map_acquire(memory_owner, domain_owner, domain,
					   iova, pa, size);
	spinlock_release(&opencca_gpu_mappings_lock);
	return accepted;
}

bool opencca_gpu_dma_retire(const void *owner, unsigned long domain,
			    unsigned long iova, unsigned long size)
{
	bool accepted;

	if (owner == NULL)
		owner = &host_dma_guard_owner;
	spinlock_acquire(&opencca_gpu_mappings_lock);
	accepted = opencca_dma_map_release(owner, domain, iova, size);
	spinlock_release(&opencca_gpu_mappings_lock);
	return accepted;
}

void smc_opencca_dma_status(unsigned long selector, struct smc_result *res)
{
	res->x[0] = RMI_SUCCESS;
	res->x[1] = 0UL;
	res->x[2] = 0UL;
	spinlock_acquire(&opencca_gpu_mappings_lock);
	if (selector == 0UL) {
		res->x[1] = 1UL; /* ABI version */
		res->x[2] =
			0UL; /* No claim of immutable hardware enforcement. */
	} else if (selector == 1UL) {
		res->x[1] = opencca_gpu_lease_active();
		res->x[2] = opencca_gpu_lease_first();
	} else if (selector == 2UL) {
		res->x[1] = opencca_dma_map_active();
		res->x[2] = OPENCCA_DMA_MAP_CAPACITY;
	} else {
		res->x[0] = RMI_ERROR_INPUT;
	}
	spinlock_release(&opencca_gpu_mappings_lock);
}

unsigned long smc_opencca_gpu_mmio_grant(unsigned long rd_addr)
{
	struct granule *g_rd;
	unsigned long status = RMI_ERROR_INPUT;

	g_rd = find_lock_granule(rd_addr, GRANULE_STATE_RD);
	if (g_rd == NULL)
		return status;
	spinlock_acquire(&opencca_gpu_mappings_lock);
	if (!gpu_private_raw_access_blocked() && opencca_gpu_mmio_grant(g_rd))
		status = RMI_SUCCESS;
	spinlock_release(&opencca_gpu_mappings_lock);
	granule_unlock(g_rd);
	return status;
}

bool opencca_gpu_authorize_mapping(const void *owner, unsigned long ipa,
				   unsigned long pa, unsigned long size,
				   unsigned long shared_base)
{
	bool allowed;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	allowed =
		opencca_gpu_mapping_allowed(owner, ipa, pa, size, shared_base);
	spinlock_release(&opencca_gpu_mappings_lock);
	return allowed;
}

/* Implemented by the RTT service: revoke and invalidate the owner's alias. */
extern bool opencca_gpu_revoke_mmio(const void *owner);

static const struct opencca_gpu_ops gpu_ops = {
	.reset = plat_opencca_gpu_reset,
	.revoke_mmio = opencca_gpu_revoke_mmio,
	.opp_valid = plat_opencca_gpu_opp_valid
};

/* Other platforms and source-only protocol fixtures retain the original ABI. */
__attribute__((weak)) bool plat_opencca_gpu_native_supported(void)
{
	return false;
}

__attribute__((weak)) void plat_opencca_gpu_native_enable(bool enabled)
{
	(void)enabled;
}

__attribute__((weak)) bool plat_opencca_gpu_native_inspect(bool full)
{
	(void)full;
	return false;
}

__attribute__((weak)) bool plat_opencca_gpu_native_fault(void)
{
	return false;
}

__attribute__((weak)) bool plat_opencca_gpu_native_drain(void)
{
	return false;
}

__attribute__((weak)) uint64_t plat_opencca_gpu_native_clock_ns(void)
{
	return 0U;
}

static const struct opencca_gpu_native_ops native_ops = {
	.device = &gpu_ops,
	.inspect = plat_opencca_gpu_native_inspect,
	.drain = plat_opencca_gpu_native_drain,
	.clock_ns = plat_opencca_gpu_native_clock_ns,
};

static void opencca_gpu_role_claim_measure(struct granule *g_rd,
					   unsigned long endpoint_id)
{
	struct rd *rd;

	granule_lock(g_rd, GRANULE_STATE_RD);
	rd = buffer_granule_map(g_rd, SLOT_RD);
	assert(rd != NULL);
	opencca_gpu_role_measure(
		rd->algorithm, endpoint_id,
		rd->measurement[OPENCCA_GPU_ROLE_MEASUREMENT_SLOT]);
	buffer_unmap(rd);
	granule_unlock(g_rd);
}

static void opencca_gpu_role_claim_clear_locked(struct granule *g_rd)
{
	struct rd *rd;

	rd = buffer_granule_map(g_rd, SLOT_RD);
	assert(rd != NULL);
	opencca_gpu_role_clear(
		rd->measurement[OPENCCA_GPU_ROLE_MEASUREMENT_SLOT]);
	buffer_unmap(rd);
}

bool opencca_gpu_isolate_service(const void *service)
{
	bool accepted, already_isolated;

	/* The RSI private adapter holds the same policy lock as RMI teardown.
	 * Do not retain the mapping lock while clearing private PT references.
	 */
	spinlock_acquire(&opencca_gpu_mappings_lock);
	already_isolated = opencca_gpu_service_isolated(
		service, xshm_endpoint_id(service));
	accepted = opencca_gpu_service_isolate(&gpu_ops, service,
					       xshm_endpoint_id(service));
	spinlock_release(&opencca_gpu_mappings_lock);
	if (accepted && !already_isolated)
		opencca_gpu_private_device_revoked();
	return accepted;
}

bool opencca_gpu_private_pt_install(unsigned long root, unsigned int slot)
{
	bool installed;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	installed = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		    plat_opencca_gpu_pt_install(root, slot);
	spinlock_release(&opencca_gpu_mappings_lock);
	return installed;
}

bool opencca_gpu_private_pt_sync(unsigned long root)
{
	bool synchronized;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	synchronized = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		       plat_opencca_gpu_pt_sync(root);
	spinlock_release(&opencca_gpu_mappings_lock);
	return synchronized;
}

bool opencca_gpu_private_pt_prepare(unsigned long root, unsigned int slot,
				    unsigned long firmware_root, bool existing)
{
	bool prepared;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	prepared = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		   plat_opencca_gpu_pt_prepare(root, slot, firmware_root,
					       existing);
	spinlock_release(&opencca_gpu_mappings_lock);
	return prepared;
}

bool opencca_gpu_private_pt_check_running(unsigned long root, unsigned int slot,
					  unsigned long firmware_root,
					  struct gpu_firmware_config *config)
{
	bool checked;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	checked = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		  plat_opencca_gpu_pt_check_running(root, slot, firmware_root,
						    config);
	spinlock_release(&opencca_gpu_mappings_lock);
	return checked;
}

bool opencca_gpu_private_pt_extend(unsigned long root, unsigned int slot,
				   unsigned long firmware_root)
{
	bool extended;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	extended = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		   plat_opencca_gpu_pt_extend(root, slot, firmware_root);
	spinlock_release(&opencca_gpu_mappings_lock);
	return extended;
}

bool opencca_gpu_private_pt_detach(unsigned long root, unsigned int slot,
				   unsigned long firmware_root, bool detached)
{
	bool stopped;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	stopped =
		opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		plat_opencca_gpu_pt_detach(root, slot, firmware_root, detached);
	spinlock_release(&opencca_gpu_mappings_lock);
	return stopped;
}

bool opencca_gpu_firmware_install(unsigned long root)
{
	bool installed;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	installed = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		    plat_opencca_gpu_firmware_install(root);
	spinlock_release(&opencca_gpu_mappings_lock);
	return installed;
}

bool opencca_gpu_private_pt_flush_live(unsigned long root, unsigned int slot,
				       unsigned long firmware_root)
{
	bool flushed;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	flushed = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		  plat_opencca_gpu_pt_flush_live(root, slot, firmware_root);
	spinlock_release(&opencca_gpu_mappings_lock);
	return flushed;
}

bool opencca_gpu_firmware_boot(unsigned long root)
{
	bool booted;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	booted = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		 plat_opencca_gpu_firmware_boot(root);
	spinlock_release(&opencca_gpu_mappings_lock);
	return booted;
}

bool opencca_gpu_firmware_configuration(unsigned long root,
					struct gpu_firmware_config *config)
{
	bool configured;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	configured = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		     plat_opencca_gpu_firmware_configuration(root, config);
	spinlock_release(&opencca_gpu_mappings_lock);
	return configured;
}

bool opencca_gpu_firmware_notify(unsigned long root)
{
	bool notified;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	notified = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		   plat_opencca_gpu_firmware_notify(root);
	spinlock_release(&opencca_gpu_mappings_lock);
	return notified;
}

bool opencca_gpu_firmware_queue_notify(unsigned long root, unsigned int csg)
{
	bool notified;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	notified = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		   plat_opencca_gpu_firmware_queue_notify(root, csg);
	spinlock_release(&opencca_gpu_mappings_lock);
	return notified;
}

bool opencca_gpu_root_statistics(unsigned int selector, unsigned long values[4])
{
	bool permitted;
	spinlock_acquire(&opencca_gpu_mappings_lock);
	permitted = opencca_gpu_state() == OPENCCA_GPU_MEDIATED &&
		    (selector == 3U || selector == 4U);
	if (permitted) {
		if (selector == 3U)
			plat_opencca_gpu_root_statistics(values);
		else
			plat_opencca_gpu_as_statistics(values);
	}
	spinlock_release(&opencca_gpu_mappings_lock);
	return permitted;
}

static void native_context_smc(unsigned long rd_pa, unsigned long packed,
			       struct smc_result *res)
{
	unsigned int action = packed & 255UL;
	unsigned int k = (packed >> 8U) & 255UL;
	unsigned int r = (packed >> 16U) & 255UL;
	unsigned int selector = action == OPENCCA_GPU_NATIVE_QUERY ? k : 0U;
	uint32_t epoch = (uint32_t)(packed >> 32U);
	struct opencca_gpu_native_result result;
	struct granule *g_rd;
	struct rd *rd;
	unsigned long rd_state;

	res->x[0] = RMI_ERROR_INPUT;
	res->x[1] = OPENCCA_GPU_NATIVE_INVALID;
	if ((packed & 0xff000000UL) != 0UL || action > OPENCCA_GPU_NATIVE_RECOVER ||
	    selector > 11U || (action == OPENCCA_GPU_NATIVE_QUERY && r != 0U))
		return;
	if (!plat_opencca_gpu_native_supported()) {
		res->x[1] = OPENCCA_GPU_NATIVE_UNSUPPORTED;
		return;
	}
	g_rd = find_lock_granule(rd_pa, GRANULE_STATE_RD);
	if (g_rd == NULL)
		return;
	rd = buffer_granule_map(g_rd, SLOT_RD);
	assert(rd != NULL);
	rd_state = get_rd_state_locked(rd);
	buffer_unmap(rd);
	granule_unlock(g_rd);
	if (rd_state != REALM_ACTIVE &&
	    !(rd_state == REALM_SYSTEM_OFF &&
	      (action == OPENCCA_GPU_NATIVE_RECOVER || action == OPENCCA_GPU_NATIVE_RETIRE ||
	       action == OPENCCA_GPU_NATIVE_QUERY)))
		return;
	/* The RMI policy lock pins RD lifetime. Do not hold its lock across the
	 * revoke callback, which obtains that same RD lock to remove raw aliases.
	 */
	spinlock_acquire(&opencca_gpu_mappings_lock);
	if ((action == OPENCCA_GPU_NATIVE_CREATE || action == OPENCCA_GPU_NATIVE_RESUME) &&
	    gpu_private_raw_access_blocked()) {
		spinlock_release(&opencca_gpu_mappings_lock);
		res->x[1] = OPENCCA_GPU_NATIVE_BUSY;
		return;
	}
	opencca_gpu_native_context(&native_ops, g_rd, action, epoch,
				  action == OPENCCA_GPU_NATIVE_QUERY ? 0U : k, r, &result);
	if (result.status == OPENCCA_GPU_NATIVE_SUCCESS)
		plat_opencca_gpu_native_enable(result.contexts != 0U);
	spinlock_release(&opencca_gpu_mappings_lock);
	if (result.status == OPENCCA_GPU_NATIVE_SUCCESS) {
		if (action == OPENCCA_GPU_NATIVE_PARK || action == OPENCCA_GPU_NATIVE_RECOVER ||
		    action == OPENCCA_GPU_NATIVE_RETIRE) {
			granule_lock(g_rd, GRANULE_STATE_RD);
			opencca_gpu_role_claim_clear_locked(g_rd);
			granule_unlock(g_rd);
		}
		res->x[0] = RMI_SUCCESS;
	}
	res->x[1] = result.status | ((unsigned long)result.phase << 8U) |
		    ((unsigned long)result.state_lost << 16U);
	res->x[2] = result.epoch;
	switch (selector) {
	case 0: res->x[3] = result.handoffs; break;
	case 1: res->x[3] = result.minimum_checks; break;
	case 2: res->x[3] = result.full_checks; break;
	case 3: res->x[3] = result.resets; break;
	case 4: res->x[3] = result.recoveries; break;
	case 5: res->x[3] = result.revoke_ns; break;
	case 6: res->x[3] = result.check_ns; break;
	case 7: res->x[3] = result.reset_ns; break;
	case 8: res->x[3] = result.contexts; break;
	case 9: res->x[3] = result.check_interval | (result.reset_interval << 8U); break;
	case 10: res->x[3] = result.faults; break;
	case 11: res->x[3] = result.drain_ns; break;
	default: break;
	}
}

void smc_opencca_gpu_pm(unsigned long operation, unsigned long argument,
			unsigned long error, struct smc_result *res)
{
	bool accepted, was_mediated;

	memset(res, 0, sizeof(*res));
	if (operation == OPENCCA_GPU_NATIVE_CONTEXT) {
		native_context_smc(argument, error, res);
		return;
	}
	if (operation == OPENCCA_GPU_PRIVATE_RECLAIM) {
		struct gpu_private_result result;

		res->x[0] = RMI_ERROR_INPUT;
		if (error != 0UL)
			return;
		/* This Host request cannot name a BO, PA or hardware root. The
		 * adapter independently proves RD lifetime and trusted revocation.
		 */
		opencca_gpu_private_reclaim(argument, &result);
		res->x[1] = opencca_gpu_state();
		res->x[2] = result.status;
		res->x[3] = result.value[0];
		if (result.status == GPU_PRIVATE_SUCCESS ||
		    result.status == GPU_PRIVATE_INCOMPLETE)
			res->x[0] = RMI_SUCCESS;
		return;
	}
	spinlock_acquire(&opencca_gpu_mappings_lock);
	was_mediated = opencca_gpu_state() == OPENCCA_GPU_MEDIATED;
	accepted =
		opencca_gpu_control(&gpu_ops, NULL, operation, argument, error);
	res->x[0] = accepted ? RMI_SUCCESS : RMI_ERROR_INPUT;
	res->x[1] = opencca_gpu_state();
	if (accepted && operation == OPENCCA_GPU_STATUS) {
		res->x[2] = plat_opencca_gpu_pa_bits();
		res->x[3] = OPENCCA_GPU_MMIO_BASE;
		res->x[4] = OPENCCA_GPU_MMIO_SIZE;
	}
	spinlock_release(&opencca_gpu_mappings_lock);
	/* RMI dispatch holds xshm_policy_lock. RELEASE success includes removal
	 * of the service's MMIO alias followed by RMM-observed reset completion;
	 * a Host-provided completion value or a raw-service RESET is insufficient.
	 * A mediated RESET also qualifies: its raw MMIO was already revoked.
	 * Retire stale firmware/context state before allowing the service to run
	 * again; a successful hardware reset has removed all installed roots.
	 */
	if (accepted && (operation == OPENCCA_GPU_RELEASE ||
			 (was_mediated && operation == OPENCCA_GPU_RESET)))
		opencca_gpu_private_device_revoked();
	if (accepted && operation == OPENCCA_GPU_RELEASE)
		opencca_gpu_irq_recovery_handoff_released();
}

void handle_rsi_opencca_gpu_control(struct rec *rec, struct rsi_result *res)
{
	unsigned long operation = rec->regs[1];
	unsigned long endpoint_id = 0UL;
	bool accepted = false;

	res->action = UPDATE_REC_RETURN_TO_REALM;
	memset(&res->smc_res, 0, sizeof(res->smc_res));
	res->smc_res.x[0] = RSI_ERROR_INPUT;
	for (unsigned int i = operation == 2UL ? 3U : 2U; i < 8U; i++) {
		if (rec->regs[i] != 0UL)
			return;
	}
	if (operation == 0UL)
		xshm_policy_lock();
	if (operation == 0UL)
		endpoint_id = xshm_endpoint_id(rec->realm_info.g_rd);
	spinlock_acquire(&opencca_gpu_mappings_lock);
	if (operation == 0UL)
		accepted = opencca_gpu_claim(rec->realm_info.g_rd, endpoint_id);
	else if (operation == 1UL)
		accepted = opencca_gpu_control(&gpu_ops, rec->realm_info.g_rd,
					       OPENCCA_GPU_RESET, 0UL, 0UL);
	else if (operation == 2UL && rec->regs[2] != 0UL && rec->regs[2] <= UINT32_MAX) {
		struct opencca_gpu_native_result native;

		opencca_gpu_native_context(&native_ops, rec->realm_info.g_rd,
			OPENCCA_GPU_NATIVE_QUERY, (uint32_t)rec->regs[2], 0U, 0U, &native);
		if (native.status == OPENCCA_GPU_NATIVE_SUCCESS &&
		    native.phase == OPENCCA_GPU_NATIVE_ACTIVE && plat_opencca_gpu_native_fault())
			accepted = opencca_gpu_native_fault(rec->realm_info.g_rd, native.epoch);
	} else if (operation == 3UL) {
		struct opencca_gpu_native_result native;

		opencca_gpu_native_context(&native_ops, rec->realm_info.g_rd,
			OPENCCA_GPU_NATIVE_QUERY, 0U, 0U, 0U, &native);
		if (native.status == OPENCCA_GPU_NATIVE_SUCCESS && native.epoch != 0U) {
			res->smc_res.x[1] = native.epoch;
			res->smc_res.x[2] = native.phase | ((unsigned long)native.state_lost << 8U);
			res->smc_res.x[3] = plat_opencca_gpu_native_clock_ns();
			accepted = true;
		}
	}
	res->smc_res.x[0] = accepted ? RSI_SUCCESS : RSI_ERROR_INPUT;
	spinlock_release(&opencca_gpu_mappings_lock);
	if (accepted && operation == 0UL)
		opencca_gpu_role_claim_measure(rec->realm_info.g_rd,
					       endpoint_id);
	if (operation == 0UL)
		xshm_policy_unlock();
}

void opencca_gpu_service_release_locked(struct granule *owner)
{
	spinlock_acquire(&opencca_gpu_mappings_lock);
	opencca_gpu_service_invalidate(owner);
	spinlock_release(&opencca_gpu_mappings_lock);
	if (owner != NULL)
		opencca_gpu_role_claim_clear_locked(owner);
}

void opencca_gpu_service_release(struct granule *owner)
{
	if (owner == NULL)
		return;
	granule_lock(owner, GRANULE_STATE_RD);
	opencca_gpu_service_release_locked(owner);
	granule_unlock(owner);
}

bool opencca_gpu_pm_destroy_allowed(struct granule *g_rd)
{
	bool allowed;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	allowed = opencca_gpu_pm_destroy_begin(g_rd);
	if (allowed)
		plat_opencca_gpu_native_enable(opencca_gpu_native_count() != 0U);
	spinlock_release(&opencca_gpu_mappings_lock);
	return allowed;
}

static enum s2_walk_status
opencca_gpu_ipa_to_pa(struct rec *rec, unsigned long ipa, unsigned long *pa,
		      unsigned long *rtt_level, enum ripas *ripas)
{
	struct s2_walk_result walk;
	enum s2_walk_status status = realm_ipa_to_pa(rec, ipa, &walk);

	if (status == WALK_SUCCESS) {
		*pa = walk.pa;
		granule_unlock(walk.llt);
	} else if (status == WALK_FAIL) {
		*rtt_level = walk.rtt_level;
		*ripas = walk.ripas_val;
	}
	return status;
}

/* Snapshot inputs, or commit all outputs, under one array-page RTT lock.
 * No outputs are published before all translations/leases have succeeded.
 */
static bool access_array(struct rec *rec, unsigned long array_ipa,
			 unsigned long *batch, unsigned long count, bool write,
			 struct rsi_result *res)
{
	struct s2_walk_result walk;
	enum s2_walk_status status = realm_ipa_to_pa(rec, array_ipa, &walk);
	struct granule *gr;
	unsigned long *array;
	size_t bytes = count * sizeof(*array);

	if (status == WALK_FAIL) {
		if (walk.ripas_val == RIPAS_EMPTY)
			res->smc_res.x[0] = RSI_ERROR_INPUT;
		else {
			res->action = STAGE_2_TRANSLATION_FAULT;
			res->rtt_level = walk.rtt_level;
		}
		return false;
	}
	if (status != WALK_SUCCESS) {
		res->smc_res.x[0] = RSI_ERROR_INPUT;
		return false;
	}
	gr = find_granule(walk.pa);
	assert(gr != NULL);
	array = buffer_granule_map(gr, SLOT_RSI_CALL);
	assert(array != NULL);
	if (write) {
		memcpy(array, batch, bytes);
		clean_dcache_range((uintptr_t)array, bytes);
	} else {
		inv_dcache_range((uintptr_t)array, bytes);
		memcpy(batch, array, bytes);
	}
	buffer_unmap(array);
	granule_unlock(walk.llt);
	return true;
}

static bool valid_array(struct rec *rec, unsigned long ipa, unsigned long count)
{
	return GRANULE_ALIGNED(ipa) && addr_in_rec_par(rec, ipa) &&
	       count != 0UL && count <= OPENCCA_GPA_TO_HPA_MAX_ENTRIES;
}

void opencca_gpu_release_realm_mappings(struct granule *g_rd)
{
	unsigned int released, active;

	spinlock_acquire(&opencca_gpu_mappings_lock);
	opencca_gpu_mmio_release(g_rd);
	released = opencca_gpu_lease_release_owner(g_rd);
	released += opencca_gpu_dma_map_release_owner(g_rd);
	active = opencca_gpu_lease_active();
	spinlock_release(&opencca_gpu_mappings_lock);
	if (released != 0U)
		INFO("[MZH][OPENCCA_GPU_UNMAP_ALL] rd=0x%lx released=%u active=%u\n",
		     granule_addr(g_rd), released, active);
}

void handle_rsi_opencca_gpa_to_hpa(struct rec *rec, struct rsi_result *res)
{
	unsigned long array_ipa = rec->regs[1], count = rec->regs[2];
	unsigned int cpu = my_cpuid();
	unsigned long *batch;
	bool acquired;

	res->action = UPDATE_REC_RETURN_TO_REALM;
	if (!valid_array(rec, array_ipa, count)) {
		res->smc_res.x[0] = RSI_ERROR_INPUT;
		return;
	}
	assert(cpu < MAX_CPUS);
	batch = gpu_batch[cpu];
	xshm_policy_lock();
	if (!access_array(rec, array_ipa, batch, count, false, res))
		goto out;
	for (unsigned long i = 0UL; i < count; i++) {
		unsigned long ipa = batch[i], level = 0UL;
		enum ripas ripas = RIPAS_EMPTY;
		enum s2_walk_status status;

		if (!GRANULE_ALIGNED(ipa) || !addr_in_rec_par(rec, ipa)) {
			res->smc_res.x[0] = RSI_ERROR_INPUT;
			goto out;
		}
		status = opencca_gpu_ipa_to_pa(rec, ipa, &batch[i], &level,
					       &ripas);
		if (status == WALK_INVALID_PARAMS ||
		    (status == WALK_FAIL && ripas == RIPAS_EMPTY)) {
			res->smc_res.x[0] = RSI_ERROR_INPUT;
			goto out;
		}
		if (status == WALK_FAIL) {
			res->action = STAGE_2_TRANSLATION_FAULT;
			res->rtt_level = level;
			goto out;
		}
	}
	spinlock_acquire(&opencca_gpu_mappings_lock);
	acquired =
		opencca_gpu_lease_acquire(rec->realm_info.g_rd, batch, count);
	spinlock_release(&opencca_gpu_mappings_lock);
	if (!acquired) {
		res->smc_res.x[0] = RSI_ERROR_INPUT;
		goto out;
	}
	if (!access_array(rec, array_ipa, batch, count, true, res)) {
		spinlock_acquire(&opencca_gpu_mappings_lock);
		opencca_gpu_lease_release(rec->realm_info.g_rd, batch, count);
		spinlock_release(&opencca_gpu_mappings_lock);
		goto out;
	}
	res->smc_res.x[0] = RSI_SUCCESS;
out:
	xshm_policy_unlock();
}

void handle_rsi_opencca_gpu_revoke(struct rec *rec, struct rsi_result *res)
{
	unsigned long array_ipa = rec->regs[1], count = rec->regs[2];
	unsigned int cpu = my_cpuid();
	unsigned long *batch;

	res->action = UPDATE_REC_RETURN_TO_REALM;
	if (!valid_array(rec, array_ipa, count)) {
		res->smc_res.x[0] = RSI_ERROR_INPUT;
		return;
	}
	assert(cpu < MAX_CPUS);
	batch = gpu_batch[cpu];
	if (!access_array(rec, array_ipa, batch, count, false, res))
		return;
	for (unsigned long i = 0UL; i < count; i++) {
		if (!GRANULE_ALIGNED(batch[i])) {
			res->smc_res.x[0] = RSI_ERROR_INPUT;
			return;
		}
	}
	spinlock_acquire(&opencca_gpu_mappings_lock);
	opencca_gpu_lease_release(rec->realm_info.g_rd, batch, count);
	spinlock_release(&opencca_gpu_mappings_lock);
	res->smc_res.x[0] = RSI_SUCCESS;
}
