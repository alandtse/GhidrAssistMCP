# `eval_python` reference

This fork adds `eval_python`, which runs Python 3 in Ghidra's context (launch Ghidra with `pyghidra` for Python 3; otherwise it falls back to Jython 2.7). The `ghidra`, `dbg`, and `reng` helper objects below are pre-injected from `src/main/resources/ghidrassist_prelude.pyprelude`; call `help(dbg)` (or any helper) from `eval_python` for its live docstrings.

## Parameters

| Parameter | Description |
| --------- | ----------- |
| `script`  | Python 3 code to execute in Ghidra's context. Requires launching Ghidra with `pyghidra.bat` for Python 3 support (or falls back to Jython 2.7). Globals: `currentProgram`, `currentAddress`, `monitor`, `state`. |
| `sync`    | Optional boolean. Default `false` (async — returns a `task_id`; call `get_task_status` with `wait_seconds` up to 60 to block until it finishes). Pass `true` for inline result on quick scripts (under ~2s) to skip the task-id round-trip. |

`toAddr` and `ghidra.get_addr` accept a Python int of any size, a hex string, or an `Address`. The stock `toAddr` fails on ints above 2^31.

A `ghidra` helper object is pre-injected with common operations:

| Helper | Description |
| ------ | ----------- |
| `ghidra.decompile(id)` | Decompile a function by name or address |
| `ghidra.get_func(id)` | Return a `Function` object by name or address |
| `ghidra.get_program(name)` | Return an open `Program` object by name |
| `ghidra.get_refs_to(addr)` | List every reference source address to an address |
| `ghidra.callers(id)` | Call sites of a function: `[(caller_entry, caller_name, call_site)]` |
| `ghidra.callees(id)` | Calls a function makes, in body order: `[(callee_entry, callee_name, call_site)]` |
| `ghidra.set_comment(addr, text, type)` | Set an EOL/PRE/POST/PLATE comment |
| `ghidra.find_struct(name)` | Return a `Structure` data type object (warning: stringifying dumps the entire field table — use `struct_summary`/`struct_fields` for compact output) |
| `ghidra.struct_summary(name)` | Compact summary: `{name, size, field_count, category}` |
| `ghidra.struct_fields(name, prefix=None)` | Slim field list: `[(offset, name, type, size)]` (optional name-prefix filter) |
| `ghidra.read_bytes(addr, length)` | Read memory as a hex string |
| `ghidra.copy_datatype(name, from_prog, to_prog)` | Copy a struct/enum between open programs |
| `ghidra.list_vt_sessions()` | List open Version Tracking sessions: `[{name, src, dst, match_count}]` |
| `ghidra.get_vt_session(idx=0)` | Return a `VTSession` by index |
| `ghidra.get_vt_matches(session, status)` | Return `[{src, dst, status, similarity, confidence}]`; filter by `ACCEPTED`/`REJECTED`/`AVAILABLE` |
| `ghidra.find_addr_in_version(addr, session)` | Find the accepted destination address for a source address across binary versions |
| `ghidra.accept_vt_match(src_addr, session)` | Accept the first available VT match for a source address |

A `dbg` helper object is also pre-injected for dynamic analysis via the Ghidra Debugger. It owns the whole debugger session lifecycle — attach, inspect, control, detach — from MCP, no GUI needed.

| Helper | Description |
| ------ | ----------- |
| `dbg.attach(pid, offer_title=None, mode='default')` | **Start a session**: attach to a running process by PID (defaults to "dbgeng attach" on Windows). `mode='observe'` uses dbgeng's `DEBUG_ATTACH_NONINVASIVE \| DEBUG_ATTACH_NONINVASIVE_NO_SUSPEND` — the target is never stopped, so it's the safe default for read-only live memory/struct work (`reng.explore`/`find_instances`/`label`/`diff*`); verified live against a running game (CPU time kept climbing throughout, confirming no suspend). `mode='default'` is invasive (suspends) and required for breakpoints/stepping/register writes. Call via `eval_python`'s default async execution, not `sync=True` — the subprocess launch and module resolution can take several seconds. Returns `{ok, offer, trace, image_base, modules_ready, armed_breakpoints, mode}` |
| `dbg.list_attach_offers()` | Attach-capable backends available for `dbg.attach` (e.g. "dbgeng attach", gdb/lldb variants) |
| `dbg.status()` | Summary dict: `{connected, trace, snap, thread, has_live_target, control_mode}`. Not connected? `dbg.attach(<pid>)` |
| `dbg.list_sessions()` | `{open_traces, connections, acceptors}` — open traces and active TraceRMI connections |
| `dbg.server_info()` | `{server_started, server_address}` — TraceRMI inbound server state (rarely needed; attach auto-starts it) |
| `dbg.execute(cmd)` | Run a raw dbgeng/WinDbg command and return its output: `k`, `~`, `lm`, `sxd av`, `.lastevent`, `!analyze -v`, `bp …`. The keystone for engine features Ghidra doesn't surface |
| `dbg.py_execute(python)` | Run raw Python in the ghidradbg backend process (`util`, `util.dbg` in scope); stdout captured |
| `dbg.health()` | Long-session resource report: `{snap_count, max_snap, thread_count, module_count, breakpoint_count, mcp_task_count}` |
| `dbg.cleanup(keep_snaps=None)` | Delete old trace snapshots via `TraceSnapshot.delete()` to compact the `.DBTrace` file (keeps current snap by default) |
| `dbg.detach()` | Clean target disconnect (interrupt → DETACH → close trace → close TraceRMI connection); keeps the debuggee process alive. Captures `last_event`/`event_registers`/`get_stack` *before* tearing the trace down, so calling it reflexively after an unexpected break doesn't lose that data. Returns `{steps, forensics: {last_event, event_registers, stack}}` |
| `dbg.get_threads()` | List all `TraceThread` objects in the active trace |
| `dbg.get_thread()` / `dbg.get_snap()` | Current thread and snapshot index |
| `dbg.get_event_thread()` | The faulting thread that caused the current break: `{tid, name, key, thread}` (`thread` is the raw `TraceThread` for `get_registers(thread=…)`) — not the parked worker `get_thread()` often returns |
| `dbg.list_modules(name_filter=None)` | Loaded modules with runtime base addresses: `[{name, base, length, path}]` — essential for ASLR conversion |
| `dbg.last_event()` | Exception/event that caused the break: `{code, first_chance, thread_id, description, raw}` (code as int, e.g. `0xc0000409`) |
| `dbg.get_registers(thread, frame, snap)` | Register values as `{name: int}` dict |
| `dbg.event_registers()` | Registers of the faulting thread via dbgeng `r` — reliable on a break (avoids trace-register-space staleness) |
| `dbg.refresh_registers()` | Force live register read from target into trace |
| `dbg.write_register(name, value)` | Write a register value (requires RW control mode) |
| `dbg.read_memory(addr, length, snap)` | Read bytes from trace memory as hex string; accepts EITHER static or live address (auto-translated) |
| `dbg.read_bytes(addr, n)` | Read `n` bytes as a Python `bytes` object (refreshes from target by default) |
| `dbg.read_u64/read_u32(addr)` / `dbg.read_ptr(addr)` / `dbg.read_int(addr, size, signed)` | Typed little-endian scalar reads (int) for chasing pointer chains and fields |
| `dbg.refresh_memory(addr, length)` | Force live memory read from target into trace; accepts either address space |
| `dbg.write_memory(addr, hex_bytes)` | Write bytes to live target memory; accepts either address space |
| `dbg.resume()` / `dbg.interrupt()` | Resume or suspend a single thread (current, or `thread=` given) |
| `dbg.resume_all()` | Resume the WHOLE process (dbgeng `g`) — use this after a `mode='default'` attach, which suspends every thread, not just one; `dbg.resume()` alone leaves the rest frozen |
| `dbg.step_into()` / `dbg.step_over()` / `dbg.step_out()` | Single-step execution |
| `dbg.kill()` | Kill the target process |
| `dbg.list_breakpoints()` | All logical breakpoints: `[{address: '0x...', state, kinds, length, name}]` |
| `dbg.set_breakpoint(addr, length, name, raw=False)` | Logical breakpoint at a static Ghidra address (auto-mapped); returns `{ok, address, state, message}`. `raw=True` issues a dbgeng `bp` on a runtime address — for unmapped/system modules (d3d11.dll, ntdll) not loaded as static programs |
| `dbg.set_raw_breakpoint(rt_addr, kind='e')` | dbgeng `bp` (execute) or `ba` (hardware r/w data) directly on a runtime address, bypassing static mapping; returns `{ok, address, command, output}` |
| `dbg.remove_raw_breakpoint(rt_addr)` | Remove the raw dbgeng breakpoint at a runtime address (pairs with `set_raw_breakpoint`); returns `{ok, address, removed, output}` |
| `dbg.delete_breakpoints(addr)` | Remove all *logical* breakpoints at a static address (also clears program-side `BreakpointMarker` bookmarks); returns `{ok, address, deleted, message}` |
| `dbg.set_exception_filter(code, disposition)` | Control dbgeng exception handling: `break`(sxe)/`second`(sxd)/`notify`(sxn)/`ignore`(sxi). `code` is an int (`0xc0000409`) or filter name (`av`,`sbo`). Returns `{ok, command, output}`. Catch one exception in a storm |
| `dbg.list_exception_filters()` | Current exception/event filter dispositions (dbgeng `sx`) |
| `dbg.ensure_static_mapping()` | Add (or update) the trace ↔ program static mapping required for breakpoints to resolve; called automatically by `set_breakpoint` |
| `dbg.get_stack(thread, snap, walk=True)` | Backtrace. Trace-recorded frames are `{level, pc}`; with `walk` and a live session returns the full parsed dbgeng `k` walk `[{level, stack_ptr, ret_addr, location, module, symbol}]` |

**Address spaces.** `dbg.set_breakpoint` / `delete_breakpoints` take static Ghidra addresses (auto-mapped to live via the trace). The memory methods (`read_memory`, `write_memory`, `refresh_memory`) accept *either* a static or a live address and translate automatically when the value falls in `currentProgram`'s image range. If `read_memory` returns all zeros for a known-mapped region, the page is "cold" — call `refresh_memory(addr, length)` first.

**Multi-version projects.** Program↔module matching defaults to an exact file-name match, so a wrong-version binary is never bound silently. When a program is loaded under a name that differs from the live module (e.g. program `SkyrimSE.1170.exe` vs live module `SkyrimSE.exe`), bind it explicitly with `dbg.use_image("SkyrimSE.exe")` or `reng.use_image("SkyrimSE.exe")` (pass `None` to reset). The override applies to `reng.image_base()`, `ensure_static_mapping`, and memory address translation.

**Raw engine passthrough.** `dbg.execute()` runs any dbgeng/WinDbg command and returns its text output. It is the keystone behind `last_event`, `set_exception_filter`, raw breakpoints, and the `get_stack` backtrace fallback — and is available directly for anything the structured helpers don't cover (`!analyze -v`, `dt`, `u`, `!teb`, etc.).

A `reng` helper object is pre-injected for reverse-engineering workflows. Works with or without a live debugger session; some methods require dynamic state, others operate purely on static analysis.

**ASLR address conversion:**

| Helper | Description |
| ------ | ----------- |
| `reng.image_base()` | Runtime image base of `currentProgram` (canonical, from trace module manager; falls back to thread-name parsing if modules aren't enumerated yet) |
| `reng.to_rt(static_addr)` | Convert static Ghidra address → live runtime address |
| `reng.to_static(rt_addr)` | Convert live runtime address → static Ghidra address |
| `reng.use_image(name)` / `dbg.use_image(name)` | Bind `currentProgram` to a differently-named live module (multi-version projects); `None` resets to exact same-name matching |

**RTTI inspection (MSVC x64):**

| Helper | Description |
| ------ | ----------- |
| `reng.rtti(rt_obj_ptr)` | Decode the C++ class name of a live object pointer (reads `vtable[-8]` → `RTTICompleteObjectLocator` → `TypeDescriptor`) |
| `reng.class_hierarchy(rt_ptr)` | Full inheritance chain: `[{class, offset, index}]` ordered base → derived |
| `reng.vtable_methods(rt_ptr, max=128)` | List vtable slots: `[{slot, rt, static, name, named}]` — `name` comes from Ghidra analysis |
| `reng.scan_vtables(prog=None)` | Scan `.rdata` for all RTTI vtables; returns `{vtable_static_addr: class_name}` (cached per program) |
| `reng.rename_vfuncs(vtable_map=None, dry_run=False)` | Bulk-rename `FUN_*` into `ClassName::vfunc_N` using `scan_vtables` map |

**ReClass.NET-style struct exploration** (backed by Ghidra's `DataTypeManager` — no parallel store; reads from and writes to the existing DTM):

| Helper | Description |
| ------ | ----------- |
| `reng.explore(rt_addr, size=256)` | Field table at a live address; inherited fields tagged `(from ClassName)`; auto-detects vtable / fn-ptrs / sub-object pointers / nulls / floats |
| `reng.follow(rt_addr, offset)` | Dereference the pointer at `[rt_addr+offset]` and `explore()` the sub-object |
| `reng.tree(rt_addr, depth=2, max_ptrs=8, size=128)` | Recursive exploration that follows pointer fields |
| `reng.diff(rt_addr1, rt_addr2, size=256, threshold=0)` | Compare two instances; returns differing 8-byte slots — the "damage one Actor, diff to find health" technique |
| `reng.snapshot_state(rt_addr, size=256, label=None)` | Capture bytes now for later temporal diffing — the single-singleton complement to `diff()` |
| `reng.diff_snapshot(rt_addr, size=256, label=None, threshold=0)` | Diff current memory against a `snapshot_state()` capture — freeze a singleton, trigger an action in-game, see what changed |
| `reng.as_array(rt_addr, offset, count, type_str='f32')` | Read N consecutive typed values (`f32`/`u32`/`ptr`/...) |
| `reng.as_known(rt_addr, offset, struct_name)` | Read an inline embedded sub-struct using a Ghidra DataType name (e.g. `NiPoint3` for an embedded XYZ) |
| `reng.read_struct(rt_addr, {fname: (off, type)})` | Read named fields from an explicit field map |
| `reng.find_type_at(rt_addr, offset, size=8)` | Cross-reference a single field against Ghidra's view (function? known vtable? small int? float?) |

**Struct authoring (C++ inheritance-aware):**

| Helper | Description |
| ------ | ----------- |
| `reng.define_class(name, own_fields, base_class=None, total_size=None, category='/')` | Create/update a struct with proper inheritance — embeds `base_class` at offset 0 so the decompiler shows `this->BaseClass_base.field` |
| `reng.build_hierarchy(rt_ptr)` | Auto-build the full RTTI inheritance chain in the DTM (e.g. `TESForm → TESObjectREFR → Actor`); preserves existing named fields |
| `reng.define_struct(name, fields, category='/')` | Flat struct (no inheritance) — for simple/value types; call with `fields={}` to inspect current definition |
| `reng.patch_struct(name, fields, force=False)` | Targeted field update for partially RE'd projects: overwrites provisional names (`unk*`/`pad*`/`gap*`/`field_*`) freely; `force=True` to overwrite established names |
| `reng.is_provisional(field_name)` | True if name matches `reng.PROVISIONAL_PREFIXES` (configurable per project) |
| `reng.apply_struct(addr, struct_name, is_runtime=False)` | Apply a Ghidra DataType to an address in the Listing view |
| `reng.label(rt_addr, fields, struct_name=None, force=False)` | One-call commit+apply+verify: patches/creates the struct, applies it, and returns the refreshed `explore()` view — collapses the usual 3-round-trip fix loop into one |
| `reng.rename_function(static_addr, new_name, namespace=None)` | Rename a function (USER_DEFINED source; survives re-analysis); optional class namespace |

For managing script files, use the `list_scripts`/`get_script_source`/`create_script`/`run_script`/`delete_script` MCP tools rather than the analysis prelude.

Typical dynamic-analysis workflow (all via `eval_python` + the `dbg` helper):
1. `dbg.attach(<pid>)` — attach to a running process (`dbg.list_attach_offers()` lists backends); creates the session. Pass `mode='observe'` for read-only work (live struct/singleton exploration) — the target is never suspended, so it's safe against a real/HMD session; the default `mode='default'` is invasive and only needed for breakpoints/stepping/register writes.
2. `dbg.status()` — confirm `connected: True`
3. `dbg.get_registers()` / `dbg.read_memory(addr, n)` / `dbg.set_breakpoint(addr)` to inspect and instrument (breakpoints/writes require `mode='default'`)
4. `dbg.resume_all()` (whole process) or `dbg.resume()` (single thread) / `dbg.interrupt()` to control execution; `dbg.detach()` when done — its return value includes captured `last_event`/registers/stack, taken before the trace is closed

To locate an object instance to inspect, use `reng.find_instances(class_or_vtable)`. For read-only live struct/singleton work end to end: `dbg.attach(pid, mode='observe')` → `reng.explore(addr)`/`find_instances`/`snapshot_state`+`diff_snapshot` → `reng.label(addr, fields)` to commit corrections → `dbg.detach()`.

## Caveats

- **Transactions:** each `eval_python` call runs inside one Ghidra transaction. The
  built-in `reng`/`ghidra` write helpers handle this correctly, but in hand-written
  scripts never end a transaction with `commit=False` — a nested abort rolls back the
  *entire* eval, silently reverting every other write in the run. Use one always-committed
  transaction. You also cannot `File → Save` from inside an eval (the active transaction
  holds the lock); call the `save_program` tool afterward instead (or save from the GUI).
- **Live VR targets:** the SteamVR compositor terminates a process that stops submitting
  frames, so any debugger break or long frozen-memory scan can kill the game. Capture fast
  then detach (`dbg.snapshot(addr, len, then='detach')`), or run under the SteamVR **null
  driver** to suspend indefinitely — note the null driver provides an HMD but no
  controllers, so controller-state structs won't populate unless controllers are emulated.
