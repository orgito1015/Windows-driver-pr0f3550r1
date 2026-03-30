# Buffer Operation Vulnerabilities

---

## BUF-01

| Field | Detail |
|-------|--------|
| **File** | `powerlimit/plpolicy/plpolicy.c` |
| **Lines** | 117, 132 |
| **Severity** | Medium |
| **Type** | Unchecked SIZE_T addition; blind copy of MaximumLength bytes |

### Vulnerable Code

```c
// lines 94, 117-132
ULONG SizeNeeded;
...
SizeNeeded = sizeof(DEVICE_REGISTRATION) + TargetDeviceName->MaximumLength;
Registration = ExAllocatePool2(POOL_FLAG_PAGED, SizeNeeded, PLPOLICY_TAG);
if (Registration == NULL) {
    Status = STATUS_INSUFFICIENT_RESOURCES;
    goto RegisterEnd;
}

RtlZeroMemory(Registration, SizeNeeded);
Registration->TargetDeviceName.Length = TargetDeviceName->Length;
Registration->TargetDeviceName.MaximumLength = TargetDeviceName->MaximumLength;
Registration->TargetDeviceName.Buffer = OffsetToPtr(Registration,
                                                    sizeof(DEVICE_REGISTRATION));

RtlCopyMemory(Registration->TargetDeviceName.Buffer,
              TargetDeviceName->Buffer,
              TargetDeviceName->MaximumLength);   // <-- copies MaximumLength bytes
```

### Issue 1 — ULONG overflow in `SizeNeeded`

`SizeNeeded` is a `ULONG`.  `TargetDeviceName->MaximumLength` is a `USHORT` (max 65 535).
`sizeof(DEVICE_REGISTRATION)` is a compile-time constant.  However, if `sizeof(DEVICE_REGISTRATION)`
is ≥ ~4 GB (unlikely today), the sum wraps.  More importantly, `SizeNeeded` is passed
as the `Size` argument to `ExAllocatePool2` which takes `SIZE_T`.  On a 64-bit kernel,
`ULONG` is only 32 bits and the actual bytes needed could exceed a `ULONG` if the structure
ever grows.

### Issue 2 — Over-read of source buffer

The code copies exactly `MaximumLength` bytes from `TargetDeviceName->Buffer`.  The
`UNICODE_STRING` contract requires only `Length` bytes to be valid data; the bytes in
`[Length, MaximumLength)` are padding and may contain stack garbage or kernel data if the
caller populated the string with `RtlInitUnicodeString` (which sets `MaximumLength = Length + 2`).
Copying those extra bytes can inadvertently leak kernel heap content into the newly allocated
pool block.

Additionally, if a malicious kernel caller supplies a `UNICODE_STRING` with
`MaximumLength > Length + 2` without backing the extra bytes with allocated memory, the
`RtlCopyMemory` reads beyond the caller's allocation.

### Impact

Potential kernel information disclosure (heap/stack bytes copied into a new pool block).
Under adversarial kernel-caller conditions: pool out-of-bounds read.

### Recommended Fix

```c
// Validate before using MaximumLength
if (TargetDeviceName->MaximumLength < TargetDeviceName->Length) {
    Status = STATUS_INVALID_PARAMETER;
    goto RegisterEnd;
}

// Copy only the valid Length bytes, not the entire MaximumLength
RtlCopyMemory(Registration->TargetDeviceName.Buffer,
              TargetDeviceName->Buffer,
              TargetDeviceName->Length);
```

---

## BUF-02

| Field | Detail |
|-------|--------|
| **File** | `filesys/cdfs/deviosup.c` |
| **Lines** | 769, 801, 833 |
| **Severity** | Medium |
| **Type** | Potentially unsafe cast prior to subtraction |

### Vulnerable Code

```c
// line 769 (similar pattern at 801 and 833)
ThisByteCount = sizeof( RIFF_HEADER ) - (ULONG) CurrentOffset;
RtlCopyMemory( UserBuffer,
               Add2Ptr( RiffHeader,
                        sizeof( RIFF_HEADER ) - ThisByteCount,
                        PCHAR ),
               ThisByteCount );
```

### Description

`CurrentOffset` is declared as `LONGLONG` (a signed 64-bit integer).  It is cast to `ULONG`
(32-bit unsigned) before the subtraction.  While the enclosing `if` at line 687 validates
`CurrentOffset < sizeof(RIFF_HEADER)`, the cast `(ULONG)CurrentOffset` silently discards the
upper 32 bits.  If `CurrentOffset` were ever negative (a `LONGLONG` invariant violation in this
driver), the cast would produce a large positive `ULONG`, causing the subtraction to underflow
and yielding a very large `ThisByteCount`.  The subsequent `RtlCopyMemory` would then write far
beyond `UserBuffer`.

The existing guard (`CurrentOffset < sizeof(RIFF_HEADER)`) does prevent this in correct usage,
but relies on the caller never producing a negative `StartingOffset`.  The IRP starting offset
comes directly from a user-mode read request; if the path that populates `StartingOffset`
inadvertently allows negative values (e.g. due to a signed/unsigned confusion elsewhere), this
cast becomes exploitable.

### Impact

Under a negative `StartingOffset`: kernel out-of-bounds write into `UserBuffer`'s MDL mapping,
potentially corrupting adjacent pool blocks.

### Recommended Fix

```c
// Explicitly guard against negative offset before the cast
NT_ASSERT(CurrentOffset >= 0);
if (CurrentOffset < 0 || (LONGLONG)CurrentOffset >= sizeof(RIFF_HEADER)) {
    return STATUS_INVALID_PARAMETER;
}
ThisByteCount = sizeof(RIFF_HEADER) - (ULONG)CurrentOffset;
```
