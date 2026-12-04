/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef OPENCCA_GPU_H
#define OPENCCA_GPU_H

#include <stdbool.h>
#include <stdint.h>

struct gpu_firmware_config;
struct granule;

#define OPENCCA_GPU_MMIO_BASE 0xfb000000UL
#define OPENCCA_GPU_MMIO_SIZE 0x200000UL

/* RMI GPU_PM: x1=operation, x2=argument, x3=completion error. RESET and
 * RELEASE execute the reset in RMM; Host cannot assert reset completion.
 */
enum opencca_gpu_operation {
	OPENCCA_GPU_RESET = 0U,
	OPENCCA_GPU_RELEASE = 1U,
	OPENCCA_GPU_OPP_BEGIN = 2U,
	OPENCCA_GPU_OPP_END = 3U,
	OPENCCA_GPU_STATUS = 4U,
	OPENCCA_GPU_POWER_OFF = 5U,
	OPENCCA_GPU_POWER_ON = 6U,
	/* Host cleanup request: argument is an RD, never a page/root address.
	 * RMM requires zero RECs, a non-NEW Realm and trusted GPU revocation.
	 */
	OPENCCA_GPU_PRIVATE_RECLAIM = 7U,
	/* x2=actual RD PA, x3=epoch[63:32]|reserved[31:24]|R[23:16]|
	 * K-or-query-selector[15:8]|native action[7:0]. Opcode 8 is reserved
	 * for the historical destructive native handoff protocol.
	 */
	OPENCCA_GPU_NATIVE_CONTEXT = 9U
};

enum opencca_gpu_state {
	OPENCCA_GPU_UNOWNED,
	OPENCCA_GPU_DESIGNATED,
	OPENCCA_GPU_RUNNING,
	OPENCCA_GPU_RESETTING,
	OPENCCA_GPU_POWERING,
	OPENCCA_GPU_QUARANTINED,
	OPENCCA_GPU_REVOKED,
	OPENCCA_GPU_DESTROYING,
	OPENCCA_GPU_OFF,
	/* Authenticated service retained, raw MMIO revoked and reset verified. */
	OPENCCA_GPU_MEDIATED
};

struct opencca_gpu_ops {
	bool (*reset)(bool preserve_irqs);
	bool (*revoke_mmio)(const void *owner);
	bool (*opp_valid)(unsigned long frequency);
};

#define OPENCCA_GPU_NATIVE_CONTEXTS 4U

enum opencca_gpu_native_action {
	OPENCCA_GPU_NATIVE_CREATE,
	OPENCCA_GPU_NATIVE_RESUME,
	OPENCCA_GPU_NATIVE_PARK,
	OPENCCA_GPU_NATIVE_RETIRE,
	OPENCCA_GPU_NATIVE_QUERY,
	OPENCCA_GPU_NATIVE_RECOVER
};

enum opencca_gpu_native_status {
	OPENCCA_GPU_NATIVE_SUCCESS,
	OPENCCA_GPU_NATIVE_INVALID,
	OPENCCA_GPU_NATIVE_STALE,
	OPENCCA_GPU_NATIVE_BUSY,
	OPENCCA_GPU_NATIVE_UNSUPPORTED,
	OPENCCA_GPU_NATIVE_QUARANTINED,
	OPENCCA_GPU_NATIVE_EXHAUSTED
};

enum opencca_gpu_native_phase {
	OPENCCA_GPU_NATIVE_UNUSED,
	OPENCCA_GPU_NATIVE_PARKED,
	OPENCCA_GPU_NATIVE_ACTIVE,
	OPENCCA_GPU_NATIVE_UNCERTAIN
};

struct opencca_gpu_native_ops {
	const struct opencca_gpu_ops *device;
	/* Trusted current MMIO checks after raw access has been revoked.
	 * Every call checks stopped DMA/MCU, disabled ASes and IRQ ownership.
	 * full additionally audits all native state and retained fault history.
	 */
	bool (*inspect)(bool full);
	bool (*drain)(void);
	uint64_t (*clock_ns)(void);
};

struct opencca_gpu_native_result {
	enum opencca_gpu_native_status status;
	enum opencca_gpu_native_phase phase;
	uint32_t epoch;
	bool state_lost;
	unsigned int contexts;
	unsigned int check_interval;
	unsigned int reset_interval;
	uint64_t handoffs;
	uint64_t minimum_checks;
	uint64_t full_checks;
	uint64_t resets;
	uint64_t recoveries;
	uint64_t faults;
	uint64_t revoke_ns;
	uint64_t check_ns;
	uint64_t drain_ns;
	uint64_t reset_ns;
};

/* The adapter validates the actual RD and holds the mapping/policy locks.
 * PARK retains every backing lease. RETIRE is allowed only from PARKED.
 * Epochs are never recycled, including after the final owner is retired.
 * QUERY epoch=0 reads current state without mutating a generation.
 */
void opencca_gpu_native_context(const struct opencca_gpu_native_ops *ops,
			       const void *candidate,
			       enum opencca_gpu_native_action action,
			       uint32_t epoch, unsigned int check_interval,
			       unsigned int reset_interval,
			       struct opencca_gpu_native_result *result);
bool opencca_gpu_native_fault(const void *candidate, uint32_t epoch);
unsigned int opencca_gpu_native_count(void);
bool plat_opencca_gpu_native_supported(void);
void plat_opencca_gpu_native_enable(bool enabled);
bool plat_opencca_gpu_native_inspect(bool full);
bool plat_opencca_gpu_native_drain(void);
bool plat_opencca_gpu_native_fault(void);
uint64_t plat_opencca_gpu_native_clock_ns(void);

/* All state/lease operations are serialized by the adapter's mapping lock. */
bool opencca_gpu_mmio_grant(const void *owner);
bool opencca_gpu_mmio_allowed(const void *owner);
bool opencca_gpu_mmio_running(const void *owner);
bool opencca_gpu_service_running(const void *owner, unsigned long endpoint_id);
bool opencca_gpu_service_isolated(const void *owner, unsigned long endpoint_id);
/* Service-initiated, irreversible until owner teardown. This is a control
 * handoff, not permission to run firmware or launch a private workload.
 */
bool opencca_gpu_service_isolate(const struct opencca_gpu_ops *ops,
				 const void *owner, unsigned long endpoint_id);
void opencca_gpu_service_invalidate(const void *owner);
void opencca_gpu_service_release_locked(struct granule *owner);
void opencca_gpu_service_release(struct granule *owner);
/* RSI adapter: mapping lock + trusted reset + private-context revocation.
 * The caller must hold xshm_policy_lock.
 */
bool opencca_gpu_isolate_service(const void *owner);
/* Internal trusted callbacks: no RSI accepts a root HPA or register script. */
bool opencca_gpu_private_pt_install(unsigned long root, unsigned int slot);
bool opencca_gpu_private_pt_sync(unsigned long root);
bool opencca_gpu_private_pt_prepare(unsigned long root, unsigned int slot,
				    unsigned long firmware_root, bool existing);
bool opencca_gpu_private_pt_check_running(unsigned long root, unsigned int slot,
					  unsigned long firmware_root,
					  struct gpu_firmware_config *config);
bool opencca_gpu_private_pt_extend(unsigned long root, unsigned int slot,
				   unsigned long firmware_root);
bool opencca_gpu_private_pt_flush_live(unsigned long root, unsigned int slot,
				       unsigned long firmware_root);
bool opencca_gpu_private_pt_detach(unsigned long root, unsigned int slot,
				   unsigned long firmware_root, bool detached);
bool opencca_gpu_firmware_install(unsigned long root);
bool opencca_gpu_firmware_boot(unsigned long root);
bool opencca_gpu_firmware_configuration(unsigned long root,
					struct gpu_firmware_config *config);
bool opencca_gpu_firmware_notify(unsigned long root);
bool opencca_gpu_firmware_queue_notify(unsigned long root, unsigned int csg);
bool opencca_gpu_mapping_allowed(const void *owner, unsigned long ipa,
				 unsigned long pa, unsigned long size,
				 unsigned long shared_base);
bool opencca_gpu_authorize_mapping(const void *owner, unsigned long ipa,
				   unsigned long pa, unsigned long size,
				   unsigned long shared_base);
bool opencca_gpu_claim(const void *owner, unsigned long endpoint_id);
bool opencca_gpu_control(const struct opencca_gpu_ops *ops, const void *caller,
			 unsigned long operation, unsigned long argument,
			 unsigned long error);
enum opencca_gpu_state opencca_gpu_state(void);
void opencca_gpu_mmio_release(const void *owner);
bool opencca_gpu_pm_destroy_begin(const void *owner);

bool plat_opencca_gpu_reset(bool preserve_irqs);
bool plat_opencca_gpu_opp_valid(unsigned long frequency);
unsigned long plat_opencca_gpu_pa_bits(void);
/* Client PT backend supports only an isolated, stopped MCU/GPU. Slot zero is
 * reserved for the trusted firmware address space. These operations
 * configure translation, never enable the MCU or ring a doorbell.
 */
bool plat_opencca_gpu_pt_install(unsigned long root, unsigned int slot);
bool plat_opencca_gpu_pt_sync(unsigned long root);
/* Prepare an unused nonzero Client AS while the trusted MCU remains running.
 * Repeated matching roots are checked without reprogramming a live AS.
 */
bool plat_opencca_gpu_pt_prepare(unsigned long root, unsigned int slot,
				 unsigned long firmware_root, bool existing);
bool plat_opencca_gpu_pt_check_running(unsigned long root, unsigned int slot,
				       unsigned long firmware_root,
				       struct gpu_firmware_config *config);
/* Additive leaf publication only: check exact live roots/attributes and no
 * duplicate AS, issue PT flush, then check again. Does not change any root.
 */
bool plat_opencca_gpu_pt_extend(unsigned long root, unsigned int slot,
				unsigned long firmware_root);
/* Trusted memory visibility primitive, also used by detach before disabling
 * the AS. Validate the same live roots/configuration around LOCK/FLUSH_MEM;
 * leave translation, queues and ownership intact. This does not establish
 * job completion or quiescence, stop later writes, return CPU cache ownership,
 * or authorize reuse/reclamation. A future live consumer must prove those
 * separate conditions. Failure may follow partial MMIO: retain all backing.
 */
bool plat_opencca_gpu_pt_flush_live(unsigned long root, unsigned int slot,
				    unsigned long firmware_root);
/* Only after trusted firmware has stopped every CSG referencing this AS.
 * Flush MEM, clear root/attributes, switch to UNMAPPED and wait for UPDATE.
 * A detached replay checks disabled hardware without writing registers.
 */
bool plat_opencca_gpu_pt_detach(unsigned long root, unsigned int slot,
				unsigned long firmware_root, bool detached);
/* Internal fixed policy: pinned arch10.8 image, AS0 only, no Client queues. */
bool plat_opencca_gpu_firmware_install(unsigned long root);
bool plat_opencca_gpu_firmware_boot(unsigned long root);
bool plat_opencca_gpu_firmware_configuration(
	unsigned long root, struct gpu_firmware_config *config);
bool plat_opencca_gpu_firmware_notify(unsigned long root);
bool plat_opencca_gpu_firmware_queue_notify(unsigned long root,
					    unsigned int csg);
bool opencca_gpu_root_statistics(unsigned int selector,
				 unsigned long values[4]);
void plat_opencca_gpu_root_statistics(unsigned long values[4]);
void plat_opencca_gpu_as_statistics(unsigned long values[4]);

#endif
