# Unsafe API Usage

---

## API-01

| Field | Detail |
|-------|--------|
| **File** | `network/wlan/WDI/HAL/phydm/phydm_debug.h` |
| **Line** | 243 |
| **Severity** | Medium |
| **Type** | Macro wraps bare `sscanf` without size constraints |

### Vulnerable Code

```c
// line 243
#define	PHYDM_SSCANF(x, y, z)	sscanf(x, y, z)
```

### Description

The `PHYDM_SSCANF` macro is an unconditional wrapper around the C Standard Library
`sscanf` function.  `sscanf` performs **no bounds checking** on the destination buffer
`z`.  If the format string `y` specifies `%s` (unbounded string scan), `sscanf` will
write characters into `z` until it encounters whitespace, potentially overflowing any
fixed-size destination buffer.

All callers of `PHYDM_SSCANF` that use `%s` or `%[…]` format specifiers without a
width limiter (e.g., `%32s`) are vulnerable to a stack or heap buffer overflow.

The safe Windows replacement is `sscanf_s`, which requires the caller to supply a
buffer-size argument for all string conversions:

```c
sscanf_s(x, "%32s", z, sizeof(z));
```

The macro hides the underlying function, making it harder to audit call sites.

### Impact

If input fed to a `PHYDM_SSCANF` call with an unbound `%s` is attacker-controlled (e.g.
via a network packet, OID, or registry value), stack or heap corruption can occur in the
WLAN driver, potentially leading to kernel code execution.

### Recommended Fix

Replace the macro with the safe variant and update all call sites to supply the buffer size:

```c
// In phydm_debug.h:
#define PHYDM_SSCANF(x, y, z, size) sscanf_s(x, y, z, size)
```

Or, if backward compatibility is required:

```c
// Suppress the unsafe function and force callers to use sscanf_s directly.
#undef PHYDM_SSCANF
// (remove the macro and migrate each call site)
```

---

## API-02

| Field | Detail |
|-------|--------|
| **File** | `storage/iscsi/src/client/wmisample.c` |
| **Lines** | 4324, 4449 |
| **Severity** | Low |
| **Type** | Use of deprecated `ExAllocatePoolWithTag` |

### Vulnerable Code

```c
// line 4324
adapterExtension->RadiusServerList = ExAllocatePoolWithTag(
    NonPagedPoolNx,
    size,
    'vrSR');

// line 4449 (same pattern)
adapterExtension->RadiusServerList = ExAllocatePoolWithTag(
    NonPagedPoolNx,
    size,
    'vrSR');
```

### Description

`ExAllocatePoolWithTag` is deprecated as of Windows 10 version 2004 (build 19041).
Microsoft replaced it with `ExAllocatePool2` and `ExAllocatePool3`, which:

1. **Zero-initialize** the allocation by default, preventing information disclosure from
   stale pool contents.
2. Have a different flag-based API that makes the pool type explicit.

The legacy API (`ExAllocatePoolWithTag`) does **not** zero-initialize memory.  If a
caller uses the returned buffer before fully populating it, stale kernel memory can be
exposed to user mode or across security boundaries (information disclosure).

In this specific code, the allocation is checked for NULL and, if non-NULL, the data is
subsequently populated.  However, the pattern is risky because partial initialization
paths (e.g., early returns on inner errors) can leave uninitialized bytes in the buffer.

### Impact

Potential kernel information disclosure through uninitialized pool memory.

### Recommended Fix

```c
// Replace ExAllocatePoolWithTag with ExAllocatePool2:
adapterExtension->RadiusServerList = ExAllocatePool2(
    POOL_FLAG_NON_PAGED_EXECUTE,   // adjust flag as needed; NX preferred
    size,
    'vrSR');
// ExAllocatePool2 returns NULL on failure AND zero-initializes on success.
// No explicit NULL check is needed before use, but is still good practice.
```

The rest of the driver (outside wmisample.c) already uses `ExAllocatePool2`; these two
sites should be updated for consistency and safety.
