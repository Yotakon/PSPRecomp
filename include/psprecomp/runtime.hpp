#pragma once

#include "psprecomp/allegrex_context.hpp"
#include "psprecomp/guest_memory.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <vector>

// The generated AOT corpus only needs the guest dispatch surface.  Host-only
// services (filesystem paths, HLE std::function values, NID registry) live in
// an opaque RuntimeHostState owned by runtime.cpp, so a generated part does not
// drag <filesystem> or <functional> into every translation unit.  Host code
// keeps the full API because it does not define PSPRECOMP_AOT_GENERATED.
#ifndef PSPRECOMP_AOT_GENERATED
#include <filesystem>
#include <functional>
#endif

namespace psprecomp {

class NidRegistry;
struct RuntimeHostState;

// generated direct-unit chaining stays on a zero-observer fast path.
// Diagnostics flip this once for the process and transparently fall back to the
// fully instrumented runtime lookup. Keeping this as a plain process-global bool
// makes the common branch one predictable load instead of a hook/table walk.
extern bool g_runtime_chain_observers_active;
// Fast-path copy of the scheduler cadence. It is configured before guest
// execution and lets compile-time direct AOT chains charge ordinary work
// without calling an out-of-line helper on every cross-unit edge.
extern std::uint64_t g_runtime_starvation_interval_fast;
// Same idea for the thread-switch generation used by every compile-time direct
// chain. Keeping it as a public fast-path scalar avoids two out-of-line accessor
// calls per chain when the compiler cannot see through a giant generated unit.
extern std::uint64_t g_runtime_thread_switch_generation_fast;

#if defined(_MSC_VER)
#define PSPRECOMP_RUNTIME_FORCEINLINE __forceinline
#define PSPRECOMP_RESTRICT __restrict
#elif defined(__GNUC__) || defined(__clang__)
#define PSPRECOMP_RUNTIME_FORCEINLINE inline __attribute__((always_inline))
#define PSPRECOMP_RESTRICT __restrict__
#else
#define PSPRECOMP_RUNTIME_FORCEINLINE inline
#define PSPRECOMP_RESTRICT
#endif

// The cross-unit hot-register cache (AotHotRegisterCache) was removed here.  It
// kept seven GPRs and six scalar FPRs live in a second object alongside
// AllegrexContext for the whole duration of a generated unit.  Inside the
// ~10,000-line single functions this corpus emits, that pushed MSVC's optimizer
// past the point where it converges: affected units never finished compiling and
// grew past 2 GB each, which exhausted system memory during a normal build.  The
// last configuration observed booting on hardware (Stage 45.7) does not have it.
struct RuntimeExecutionContextToken {
    std::int32_t thread_uid{-1};
    std::uint64_t switch_generation{};
};

void set_runtime_thread_identity(std::int32_t uid, const std::string &name) noexcept;
[[nodiscard]] std::int32_t runtime_thread_uid() noexcept;
[[nodiscard]] const char *runtime_thread_name() noexcept;
[[nodiscard]] std::uint32_t runtime_dispatch_pc() noexcept;
[[nodiscard]] RuntimeExecutionContextToken capture_runtime_execution_context() noexcept;
[[nodiscard]] bool runtime_execution_context_matches(RuntimeExecutionContextToken token) noexcept;
// Hot direct-chain guard.  The generation increments on every PSP thread
// identity transition, including switch-away/switch-back, so one 64-bit value
// is sufficient to detect stale native caller frames.  Keep the richer token
// above for diagnostics and generic/indirect paths.
[[nodiscard]] std::uint64_t runtime_thread_switch_generation() noexcept;
[[nodiscard]] bool runtime_thread_switch_generation_matches(std::uint64_t generation) noexcept;

class Runtime {
public:
    using RecompiledFunction = void (*)(Runtime &, AllegrexContext &);
    using RecompiledEntryFunction = void (*)(Runtime &, AllegrexContext &, std::uint16_t,
                                             GuestMemory::AotFastView &);
    using NativeFastPath = void (*)(Runtime &, AllegrexContext &);
#ifndef PSPRECOMP_AOT_GENERATED
    using HleFunction = std::function<void(Runtime &, AllegrexContext &)>;
#endif

    explicit Runtime(std::uint32_t ram_size = 32u * 1024u * 1024u);
    ~Runtime();

    GuestMemory &memory() noexcept { return memory_; }
    // Contexto del hilo en ejecucion (el host lo guarda/restaura al cambiar).
    AllegrexContext &context() noexcept { return cpu_; }
    const AllegrexContext &context() const noexcept { return cpu_; }
    // Pide al bucle de despacho que devuelva el control al host (yield).
    void request_yield() noexcept { yield_requested_ = true; }
    const GuestMemory &memory() const noexcept { return memory_; }
    NidRegistry &nids() noexcept;
    const NidRegistry &nids() const noexcept;

    void register_function(std::uint32_t address, RecompiledFunction function, std::string name);
#ifndef PSPRECOMP_AOT_GENERATED
    void register_hle(std::string library, std::uint32_t nid, HleFunction function);
#endif
    [[nodiscard]] bool has_function(std::uint32_t address) const;
    [[nodiscard]] std::size_t function_count() const noexcept;

    // ------------------------------------------------------------------
    // Overlay code dispatch: resolution by (overlay id, pc).
    //
    // Some titles keep code modules ("overlays") in an archive and load them
    // on demand into load windows that are reused by different modules.  A
    // single global `address -> function` map is wrong for them: after a second
    // module is copied over the same window, a PC-only lookup would keep
    // returning the first module's translated code.
    //
    // Usage (host):
    //   register_overlay(id, base, size);      // declare the module window
    //   begin_overlay_registration(id);        // scope the AOT registrar...
    //   registrar_overlay_aot(rt, "game");     // ...it calls register_function
    //   end_overlay_registration();
    //   activate_overlay(id);                  // on mount
    //   deactivate_overlay(id);                // on unmount (optional; a new
    //                                          // activation over the same
    //                                          // window deactivates the old)
    //
    // While a registration is in progress, register_function() entries that
    // fall inside that overlay's window go to the overlay table and are NOT
    // written to the global map.  activate_overlay() makes the window visible
    // to the normal dispatcher; lookup_overlay() reads an overlay table
    // directly.  If no active overlay covers a PC the dispatcher falls back to
    // the global map exactly as before, so the EBOOT and non-overlay code keep
    // their current behaviour.  Inside an active overlay window resolution is
    // exclusive: a missing entry is a miss, never the previous module's code.
    //
    // IDs are chosen by the host (any positive value; negative values are
    // rejected).  register_overlay() is idempotent for the same id/window.
    using OverlayId = std::int32_t;
    bool register_overlay(OverlayId id, std::uint32_t base, std::uint32_t size);
    void unregister_overlay(OverlayId id);
    bool begin_overlay_registration(OverlayId id);
    void end_overlay_registration();
    bool activate_overlay(OverlayId id);
    void deactivate_overlay(OverlayId id);
    [[nodiscard]] bool overlay_active(OverlayId id) const noexcept;
    // Overlay owning `pc` in the current mount state, or -1.
    [[nodiscard]] OverlayId overlay_id_at(std::uint32_t pc) const noexcept;
    [[nodiscard]] RecompiledFunction lookup_overlay(OverlayId id, std::uint32_t pc) const noexcept;
    // The exact function the dispatcher would run for this PC right now
    // (active overlay table first, then the global EBOOT table). Diagnostics
    // and mount self-tests use it to prove which module owns a shared window.
    [[nodiscard]] RecompiledFunction resolve_function(std::uint32_t pc) const noexcept {
        return lookup_function(pc);
    }
    [[nodiscard]] std::uint32_t overlay_base(OverlayId id) const noexcept;
    [[nodiscard]] std::uint32_t overlay_size(OverlayId id) const noexcept;
    [[nodiscard]] std::size_t overlay_function_count(OverlayId id) const noexcept;
    // Diagnostics for a reused load window: first canonical PC present in both
    // overlay tables.  Returns false when the two modules share no entry.
    [[nodiscard]] bool overlay_common_pc(OverlayId first, OverlayId second,
                                         std::uint32_t *pc) const noexcept;
    // Diagnostics: first PC present in `first` but absent from `other`.
    [[nodiscard]] bool overlay_unique_pc(OverlayId first, OverlayId other,
                                         std::uint32_t *pc) const noexcept;
    // Number of outer-plus-chained resolutions served from this overlay's
    // table.  Diagnostics for "the dispatcher really used overlay N".
    [[nodiscard]] std::uint64_t overlay_dispatch_count(OverlayId id) const noexcept;

#ifndef PSPRECOMP_AOT_GENERATED
    void set_game_root(std::filesystem::path root);
    [[nodiscard]] const std::filesystem::path &game_root() const noexcept;
    [[nodiscard]] std::filesystem::path translate_path(const std::string &psp_path) const;
#endif

    void run(std::uint32_t entry, std::uint64_t max_dispatches = 10'000'000u);
    void stop(std::string reason);
    [[nodiscard]] bool stopped() const noexcept;
    [[nodiscard]] const std::string &stop_reason() const noexcept;

    void unsupported(std::uint32_t pc, std::uint32_t instruction, const std::string &reason);
    void arithmetic_overflow(std::uint32_t pc, std::uint32_t instruction);
    void invoke_import(std::string_view library, std::uint32_t nid, AllegrexContext &ctx);
    // Generated import wrappers have a stable numeric slot. Resolve the
    // library/NID hash maps only on the first call, then invoke the bound HLE
    // std::function directly on every subsequent frame.
    void invoke_import_cached(std::uint32_t slot, std::string_view library,
                              std::uint32_t nid, AllegrexContext &ctx);
    // Executes one registered AOT function in a caller-supplied context without
    // charging guest scheduler work. Used by host render integrations that must
    // call a pure guest math helper with an isolated stack/context.
    [[nodiscard]] bool invoke_isolated_aot(std::uint32_t address,
                                           AllegrexContext &ctx);
    // Profiles may register native replacements for selected guest functions.
    // Generated profile code can call this API without putting game-specific
    // addresses or implementations in the reusable runtime.
    void register_native_fast_path(std::uint32_t address, NativeFastPath function);
    void invoke_native_fast_path(std::uint32_t address, AllegrexContext &ctx);

    // Bounded cross-unit call chaining.
    //
    // The hottest guest routines are five-instruction leaves in a different
    // generated unit than their caller, so a plain `jal` costs two full outer
    // dispatches: one to enter the leaf and one to return.  This executes an
    // ordinary translated unit inline instead, leaving ctx.pc wherever the
    // callee stopped so the caller can resume locally only when it matches its
    // own return address.
    //
    // It stays safe because a generated unit never runs an import inline: any
    // `jal` to an import wrapper leaves the unit through the outer loop.  Every
    // thread switch therefore still happens with the runtime in control, and a
    // switched context is rejected by an execution-context token before the
    // generated caller is allowed to resume its local native frame.  Checking
    // only the return PC is insufficient because another PSP thread can resume
    // at the same address.  Depth is bounded so guest recursion cannot exhaust
    // the native stack.  PSPRECOMP_NO_CHAIN=1 disables it for A/B checks.
    [[nodiscard]] bool invoke_chained_call(AllegrexContext &ctx,
                                           GuestMemory::AotFastView *shared_aot_mem = nullptr);
    // Fast path for compile-time-known cross-unit targets.  Automatic AOT knows
    // the unit index of every function seed and can avoid the large guest-PC
    // dispatch table.  Units containing an import/HLE/host override fall back to
    // the exact per-PC chainability path at runtime.
    [[nodiscard]] bool invoke_chained_unit(AllegrexContext &ctx, std::uint32_t unit_index,
                                           GuestMemory::AotFastView *shared_aot_mem = nullptr);

    // compile-time unit chain.  Automatic AOT knows both the target
    // function symbol and its seed unit, so the normal path becomes a direct
    // native call.  LTCG can optimize across that edge and the CPU no longer
    // pays an indirect function-pointer branch on every fixed cross-unit
    // jump/JAL.
    //
    // The one table equality check is intentional: if install_profile() later
    // overlays an import/HLE/host replacement in that unit, registration poisons
    // generated_units_[UnitIndex].  We then fall back to the old exact path and
    // unwind to outer dispatch instead of bypassing the replacement.
    template <auto Function, std::uint32_t UnitIndex, std::uint16_t DirectEntryId = 0u,
              std::uint32_t DirectTargetPc = 0u>
    [[nodiscard]] PSPRECOMP_RUNTIME_FORCEINLINE bool invoke_chained_direct(
        AllegrexContext &ctx, GuestMemory::AotFastView *shared_aot_mem = nullptr) {
#if defined(PSPRECOMP_AOT_PRODUCTION_FASTPATHS)
        if (UnitIndex >= generated_units_.size() || !generated_unit_layout_valid_) {
#else
        if (g_runtime_chain_observers_active ||
            UnitIndex >= generated_units_.size() ||
            !generated_unit_layout_valid_) {
#endif
            if constexpr (DirectTargetPc != 0u) ctx.pc = DirectTargetPc;
            return invoke_chained_unit(ctx, UnitIndex, shared_aot_mem);
        }
        if (generated_unit_disabled_[UnitIndex] != 0u) {
            // A unit can be poisoned because it contains PSP import stubs while
            // other exact entries in the same pages remain ordinary AOT.
            // codegen sends known import targets straight to outer
            // dispatch, so for the remaining fixed targets use the exact per-PC
            // chain table rather than pessimistically abandoning all chaining in
            // the mixed unit. Host/HLE overrides are still non-chainable there.
            if constexpr (DirectTargetPc != 0u) {
                ctx.pc = DirectTargetPc;
                return invoke_chained_call(ctx, shared_aot_mem);
            } else {
                return false;
            }
        }
        if (chain_depth_ >= chain_depth_limit_) {
            // The caller removed the ordinary ctx.pc=target store from the hot
            // path. Restore it only on the rare depth-limit unwind so the outer
            // dispatcher still enters the exact guest destination.
            if constexpr (DirectTargetPc != 0u) ctx.pc = DirectTargetPc;
            return false;
        }

        // compile-time direct chains also carry their exact target
        // PC/entry id as template constants. The generated caller therefore does
        // not dirty AllegrexContext::pc before every successful native call; the
        // target PC is materialized only if chaining must unwind/fallback.
        //
        // compile-time direct chains no longer load the global PSP
        // thread generation before and after every native unit call.  The only
        // safe point able to switch PSP ownership while generated frames remain
        // nested is run_starvation_boundary(), which raises one Runtime-local
        // invalidation flag.  All active direct ancestors see that same hot
        // byte and unwind. This replaces two process-global 64-bit loads on
        // every fixed cross-unit transfer with one normally-false local load.
        struct DepthGuard {
            std::uint32_t &depth;
            explicit DepthGuard(std::uint32_t &value) : depth(value) { ++depth; }
            ~DepthGuard() { --depth; }
        } guard(chain_depth_);
        if constexpr (DirectEntryId != 0u &&
                      std::is_invocable_v<decltype(Function), Runtime &, AllegrexContext &, std::uint16_t,
                                          GuestMemory::AotFastView &>) {
            if (shared_aot_mem != nullptr) {
                Function(*this, ctx, DirectEntryId, *shared_aot_mem);
            } else {
                auto local_aot_mem = memory_.aot_fast_view();
                Function(*this, ctx, DirectEntryId, local_aot_mem);
            }
        } else if constexpr (DirectEntryId != 0u &&
                             std::is_invocable_v<decltype(Function), Runtime &, AllegrexContext &, std::uint16_t>) {
            Function(*this, ctx, DirectEntryId);
        } else {
            Function(*this, ctx);
        }
#if !defined(PSPRECOMP_AOT_PRODUCTION_FASTPATHS)
        if (track_dispatch_counters_) {
            ++chained_dispatches_;
            ++dispatch_work_count_;
        }
#endif

        // A scheduler boundary in any descendant switched PSP ownership.
        // Unwind every still-live native caller without touching another global
        // generation counter or scheduling from stale guest registers.
        if (chain_context_invalidated_) {
            const std::uint64_t interval = g_runtime_starvation_interval_fast;
            if (interval != 0u) ++dispatches_since_import_;
            return false;
        }

        const std::uint64_t starvation_interval = g_runtime_starvation_interval_fast;
        if (starvation_interval == 0u) return true;
        if (++dispatches_since_import_ < starvation_interval) return true;
        return run_starvation_boundary(ctx);
    }

    // Registra una unidad AOT y las páginas de [unit_address, unit_address +
    // unit_span). El despacho rápido resuelve page = (pc - base) >> 9 a la
    // unidad; si esa unidad no reconoce el PC exacto (varias funciones por
    // página con partición por semillas) el dispatcher reintenta la tabla exacta.
    void register_generated_unit(std::uint32_t unit_index, std::uint32_t unit_address,
                                 std::uint32_t unit_span, RecompiledFunction function,
                                 RecompiledEntryFunction entry_function = nullptr);
    [[nodiscard]] std::uint64_t dispatch_work_count() const noexcept { return dispatch_work_count_; }
    // Outer dispatches whose page-mapped unit did not recognize the exact PC and
    // had to be retried on the exact per-PC table. Diagnostics only.
    [[nodiscard]] std::uint64_t generated_unit_page_fallbacks() const noexcept {
        return generated_unit_page_fallbacks_;
    }

    AllegrexContext &cpu() noexcept;
    const AllegrexContext &cpu() const noexcept;

    // Ordered "library:nid -> call count" snapshot, empty unless
    // PSPRECOMP_HLE_HISTOGRAM is set.  Used to tell a synchronous compute phase
    // apart from a wait loop the host never satisfies.
    [[nodiscard]] std::vector<std::pair<std::string, std::uint64_t>> hle_histogram() const;
    void report_hle_histogram(std::size_t limit = 25u) const;

private:
    struct FunctionEntry {
        RecompiledFunction function{};
        std::string name;
    };

    // Overlay tables live apart from functions_/direct_functions_ so a second
    // module mounted in the same window cannot overwrite or inherit the first
    // module's entries.
    struct OverlayModule {
        std::uint32_t base{};
        std::uint32_t size{};
        bool active{};
        std::unordered_map<std::uint32_t, FunctionEntry> functions;  // keyed by canonical PC
    };
    struct OverlayWindow {
        std::uint32_t begin{};
        std::uint32_t end{};
        OverlayId id{-1};
    };
    // Id of the active overlay whose window contains a canonical PC, or -1.
    [[nodiscard]] OverlayId active_overlay_id(std::uint32_t canonical_pc) const noexcept;

    static std::string hle_key(std::string_view library, std::uint32_t nid);
    [[nodiscard]] RecompiledFunction lookup_function(std::uint32_t address) const noexcept;
    // Two-level dense lookup for the production outer dispatcher.  A 512 B page
    // indexes a tiny list of the units that *start* inside it, plus the last
    // unit that started before the page.  That predecessor is exactly the unit
    // owning any PC covered by the function-seed partition, so the fast path
    // resolves the common case without the exact per-PC table.  page_unit_fallback
    // remains for PCs that land in a gap or inside a delay-slot/entry mismatch.
    [[nodiscard]] std::uint32_t lookup_generated_unit_index(std::uint32_t address) const noexcept;
    [[nodiscard]] RecompiledFunction lookup_generated_unit(std::uint32_t address) const noexcept;
    // Builds the page index lazily after the last register_generated_unit() (and
    // again if register_function() poisons a unit later).  Registration order is
    // free: codegen registers parts in ascending order, overlays register
    // (overlay_id, pc) tables separately, and manual callers may register any
    // order.
    void ensure_generated_unit_page_index() const;
    // Exact-PC retry for a page-resolved unit that did not recognize the PC.
    // Restores the previous hard error (unsupported internal entry) when the
    // exact table cannot do better, so diagnostics do not regress.
    void page_unit_fallback(std::uint32_t pc, RecompiledFunction page_function);
    [[nodiscard]] const FunctionEntry *lookup_entry(std::uint32_t address) const noexcept;
    // Returns false only when the starvation/preemption hook changed the PSP
    // execution context at this safe boundary.
    [[nodiscard]] bool account_dispatch_work(AllegrexContext &ctx, bool allow_preemption);
    // Called only once per configured scheduler interval by the header-inline
    // direct-chain fast path. Keeping hook/context-token work here leaves the
    // other ~4095 boundaries as a counter increment + predictable compare.
    [[nodiscard]] bool run_starvation_boundary(AllegrexContext &ctx);

    GuestMemory memory_;
    AllegrexContext cpu_;
    std::unordered_map<std::uint32_t, FunctionEntry> functions_;
    // Overlay state.  `active_overlays_` is sorted by begin address and stays
    // empty for titles (and for the EBOOT phase of titles with overlays), so
    // the normal dispatch path only pays one predictable emptiness check.
    std::unordered_map<OverlayId, OverlayModule> overlays_;
    std::vector<OverlayWindow> active_overlays_;
    // Overlays whose registrar is currently running (register_function is
    // routed to the innermost one; the stack keeps nested scopes honest).
    std::vector<OverlayId> overlay_registration_stack_;
    mutable std::unordered_map<OverlayId, std::uint64_t> overlay_dispatch_counts_;
    bool overlay_trace_dispatch_{};
    // Direct PC table, covering only the registered code window rather than all
    // of guest RAM.  direct_base_ is its 1 MiB-aligned first canonical address.
    std::vector<RecompiledFunction> direct_functions_;
    // Same indexing, but null for import wrappers and every other non-unit
    // entry, so chaining can reject them with one array probe.
    std::vector<RecompiledFunction> direct_chainable_;
    // Dense tables for unit dispatch and compile-time direct unit chaining.
    // One unit per guest function seed (8.5k units for the PES 6 EBOOT alone)
    // means the old fixed 512-entry window no longer fits, so these are sized by
    // registration. The tables are indexed by the unit id codegen assigns in
    // ascending seed order; guest PCs reach them through the page table below.
    std::vector<RecompiledFunction> generated_units_;
    // Entry-form companion used by dynamic JR/JALR chains so they can share the
    // caller's AotFastView instead of rebuilding RAM pointers/limits each unit.
    std::vector<RecompiledEntryFunction> generated_unit_entries_;
    // Consulted only while registering. An overlapping host/import entry poisons
    // the whole unit for the fast path; calls then unwind to exact PC dispatch.
    std::vector<std::uint8_t> generated_unit_disabled_;
    // First guest address and trimmed span of each unit.  The span is used only
    // when a host/import override poisons the unit that owns a PC.
    std::vector<std::uint32_t> generated_unit_address_;
    std::vector<std::uint32_t> generated_unit_span_;
    // Two-level page index, built lazily from generated_unit_address_ sorted by
    // address.  page -> [begin[page], begin[page+1]) is a range in
    // generated_unit_page_starts_ holding the unit ids that start in that page;
    // page_prev[page] is the last unit that started before the page (the
    // spanning candidate). 8 B per 512 B of guest text.
    static constexpr std::uint32_t kGeneratedUnitPageShift = 9u;
    mutable std::vector<std::uint32_t> generated_unit_page_begin_;
    mutable std::vector<std::uint32_t> generated_unit_page_prev_;
    mutable std::vector<std::uint32_t> generated_unit_page_starts_;
    mutable std::uint32_t generated_unit_page_base_{};
    mutable bool generated_unit_page_index_built_{};
    bool generated_unit_layout_valid_{true};
    // Diagnostics: dispatches whose page-mapped unit did not recognize the PC.
    std::uint64_t generated_unit_page_fallbacks_{};
    std::uint32_t direct_base_{};
    std::uint32_t chain_depth_{};
    std::uint32_t chain_depth_limit_{};
    // Set only when a scheduler safe-point actually changes PSP execution
    // ownership while native AOT frames may still be nested. Cleared at the
    // beginning of each outer Runtime dispatch.
    bool chain_context_invalidated_{};
    std::uint64_t dispatches_since_import_{};
    std::uint64_t chained_dispatches_{};
    std::uint64_t dispatch_work_count_{};
    std::unordered_map<std::uint32_t, NativeFastPath> native_fast_paths_;
    // Host-only services (NidRegistry, HLE std::function map, import bindings,
    // game root).  Keeping them behind this pointer lets generated AOT parts
    // include runtime.hpp without <filesystem>/<functional> and without changing
    // the Runtime layout between host and generated translation units.
    RuntimeHostState *host_state_{};
    bool stopped_{};
    bool yield_requested_{};
    std::string stop_reason_;
    bool hle_histogram_enabled_{};
    // keep high-frequency dispatch counters completely cold unless
    // the user explicitly asks for them. They previously dirtied the Runtime
    // cache line on every native chained call during normal gameplay.
    bool track_dispatch_counters_{};
};

// Identifies the PSP execution context that entered a host import wrapper.
// A kernel HLE call may schedule a different thread while the wrapper is still
// on the native stack.  Checking only ctx.pc is insufficient because the new
// thread can legitimately be waiting at the same import stub.  The switch
// generation makes return-address normalization conditional on still owning
// the original PSP thread context.

// Prints one "[count-pc] pc=... hits=..." line per address armed through
// PSPRECOMP_COUNT_PC (comma-separated, up to eight).  Counts both entry paths,
// the outer dispatch loop and invoke_chained_call, so a routine reached only
// through cross-unit chaining is still seen.  Answers "does this guest routine
// ever run?" without the overhead that makes the chain tracer alter the run.
void report_counted_pcs();

// Replaced by psp_recomp output once a real function map is available.
void register_generated_functions(Runtime &runtime);

// Optional liveness callback for the host.  It is invoked from the production
// dispatch loop roughly every `interval` outer dispatches so a presentation
// layer can stay informative during long synchronous guest phases.  Passing a
// null hook or a zero interval disables it and restores the previous loop.
using RuntimeHeartbeatHook = void (*)(std::uint64_t dispatch, std::uint32_t pc);
void set_runtime_heartbeat_hook(RuntimeHeartbeatHook hook, std::uint64_t interval) noexcept;

// Execution-driven time and preemption.
//
// On real hardware the PSP clock advances with executed cycles and the kernel
// preempts from a timer interrupt.  A cooperative runtime that only advances
// virtual time when a thread sleeps deadlocks against guest busy-waits: the
// world loader polls sceKernelGetSystemTime / sceKernelPollEventFlag /
// sceUmdGetDriveStat without ever blocking, so the clock froze and the UMD
// stream thread it was waiting on never came due.
//
// The hook fires from the outer dispatch loop every `interval` dispatches,
// regardless of how often the guest enters the kernel, and never from inside a
// chained call.  A dispatch boundary is a safe preemption point because ctx.pc
// is precisely the next instruction to run.
using RuntimeStarvationHook = void (*)(Runtime &, AllegrexContext &);
void set_runtime_starvation_hook(RuntimeStarvationHook hook, std::uint64_t interval) noexcept;

// One-shot scheduling barriers and other host services occasionally need to
// observe a completed *outer* dispatch.  This fires after a translated unit or
// import wrapper returns to Runtime::run, never from inside a chained call.
// `dispatch_pc` and `dispatch_thread_uid` identify the unit and PSP thread
// that started the dispatch, even if an HLE call switched `ctx` to another
// thread before the translated wrapper returned.
using RuntimePreDispatchHook = void (*)(Runtime &, AllegrexContext &, std::uint32_t dispatch_pc,
                                        std::int32_t dispatch_thread_uid);
void set_runtime_pre_dispatch_hook(RuntimePreDispatchHook hook) noexcept;
using RuntimePostDispatchHook = void (*)(Runtime &, AllegrexContext &, std::uint32_t dispatch_pc,
                                         std::int32_t dispatch_thread_uid);
void set_runtime_post_dispatch_hook(RuntimePostDispatchHook hook) noexcept;
// Se invoca cuando un despacho no tiene funcion AOT/HLE registrada. Si devuelve
// true el runtime considera el pc "atendido" (por ejemplo saltando a $ra) y
// sigue ejecutando; si no, se detiene como siempre.
using RuntimeMissHook = bool (*)(Runtime &, AllegrexContext &, std::uint32_t pc);
void set_runtime_miss_hook(RuntimeMissHook hook) noexcept;

// Optional diagnostics around native cross-unit calls.  Unlike the outer
// dispatch hooks these fire for calls performed through invoke_chained_call(),
// so a host profile can inspect a nested guest routine without disabling the
// fast chaining path or changing guest timing.  `target_pc` is captured before
// the callee runs and `native_depth` is the zero-based chained-call depth.
using RuntimePreChainedCallHook = void (*)(Runtime &, AllegrexContext &, std::uint32_t target_pc,
                                           std::uint32_t native_depth);
using RuntimePostChainedCallHook = void (*)(Runtime &, AllegrexContext &, std::uint32_t target_pc,
                                            std::uint32_t native_depth);
void set_runtime_pre_chained_call_hook(RuntimePreChainedCallHook hook) noexcept;
void set_runtime_post_chained_call_hook(RuntimePostChainedCallHook hook) noexcept;

#undef PSPRECOMP_RUNTIME_FORCEINLINE

} // namespace psprecomp
