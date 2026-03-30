# IOCTL Handling Vulnerabilities

---

## IOCTL-01

| Field | Detail |
|-------|--------|
| **File** | `general/ioctl/wdm/sys/sioctl.c` |
| **Lines** | 394–429, 441 |
| **Severity** | Medium |
| **Type** | TOCTOU (Time-of-Check-Time-of-Use) in METHOD_NEITHER IOCTL handling |

### Vulnerable Code

```c
// lines 394-441 (METHOD_NEITHER handler)
inBuf  = irpSp->Parameters.DeviceIoControl.Type3InputBuffer;
outBuf = Irp->UserBuffer;

// STEP 1 — Check: ProbeForRead validates address inside try/except
try {
    ProbeForRead(inBuf, inBufLength, sizeof(UCHAR));

    // Direct user-buffer access inside the same try/except
    PrintChars(inBuf, inBufLength);            // <-- reads user pages directly
}
except(EXCEPTION_EXECUTE_HANDLER) {
    ntStatus = GetExceptionCode();
    break;
}

// STEP 2 — Use: IoAllocateMdl runs OUTSIDE the try/except
mdl = IoAllocateMdl(inBuf, inBufLength, FALSE, TRUE, NULL);
```

### Description

For `METHOD_NEITHER` IOCTLs, the I/O Manager performs **no buffer validation**.
The driver receives raw user-mode virtual addresses in `Type3InputBuffer` and `Irp->UserBuffer`.

The pattern in `sioctl.c` correctly wraps `ProbeForRead` and the first direct buffer access
(`PrintChars`) inside a try/except block.  However, `PrintChars` accesses the user-mode pages
**before** those pages are locked via `MmProbeAndLockPages`.  Because `ProbeForRead` only
validates address range and access rights at a single instant, a concurrent user-mode thread
can:

1. Pass the `ProbeForRead` check.
2. Free or remap the virtual memory between `ProbeForRead` and `PrintChars`.
3. Cause `PrintChars` to read from re-mapped memory (containing attacker-controlled data)
   or trigger a page fault that is caught by the exception handler but results in a
   status code that may not be properly propagated.

Additionally, the `IoAllocateMdl` call at line 441 occurs **after** the try/except block.
If the earlier try/except block catches an exception and `break`s, the code correctly exits.
However, if `PrintChars` reads from a concurrently freed mapping and does NOT raise an
exception (because another mapping is silently placed at the same VA), the driver may log
incorrect data without detecting the tampering.

### Impact

- **TOCTOU data injection**: an attacker can cause the driver to operate on different data
  in `PrintChars` vs the subsequently locked buffer (double-fetch).
- **Incomplete audit trail**: `PrintChars` logs the initial (possibly replaced) content;
  the locked copy may differ.

In a production driver that uses the logged or processed value for security decisions
(e.g., to authorise a privileged operation), this divergence can bypass access control checks.

### Recommended Fix

Access user-mode buffers **only** through the MDL-locked system mapping.  Remove all direct
accesses to `inBuf`/`outBuf` before the pages are locked:

```c
inBuf  = irpSp->Parameters.DeviceIoControl.Type3InputBuffer;
outBuf = Irp->UserBuffer;

// Do NOT read inBuf directly here.  Immediately build and lock the MDL.
mdl = IoAllocateMdl(inBuf, inBufLength, FALSE, TRUE, NULL);
if (!mdl) {
    ntStatus = STATUS_INSUFFICIENT_RESOURCES;
    break;
}

try {
    MmProbeAndLockPages(mdl, UserMode, IoReadAccess);
}
except(EXCEPTION_EXECUTE_HANDLER) {
    ntStatus = GetExceptionCode();
    IoFreeMdl(mdl);
    break;
}

// Map into system space — now safe to read without TOCTOU risk
buffer = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
if (!buffer) {
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    ntStatus = STATUS_INSUFFICIENT_RESOURCES;
    break;
}

PrintChars(buffer, inBufLength);   // read from locked system mapping only
```
