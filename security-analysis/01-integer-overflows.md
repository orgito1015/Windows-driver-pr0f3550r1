# Integer Overflow Vulnerabilities

Integer overflows in kernel drivers are particularly dangerous because they can corrupt
pool allocations (leading to heap overflows), corrupt pointer arithmetic, or cause
under-allocation followed by an out-of-bounds write.

---

## INT-01

| Field | Detail |
|-------|--------|
| **File** | `general/toaster/toastDrv/kmdf/func/featured/wmi.c` |
| **Line** | 313 |
| **Severity** | Medium |
| **Type** | Operator-precedence integer truncation |

### Vulnerable Code

```c
// line 312-314
string.Buffer = L"Aishwarya\0\0";
string.Length = (USHORT) (wcslen(string.Buffer) + 1) * sizeof(WCHAR);
string.MaximumLength = string.Length + sizeof(UNICODE_NULL);
```

### Description

Due to C operator precedence, the cast `(USHORT)` applies only to the sub-expression
`(wcslen(string.Buffer) + 1)`.  The multiplication by `sizeof(WCHAR)` (which is `2`)
then occurs **after** the truncation, meaning the final product can exceed `USHORT_MAX`
(65 535) before being silently truncated on assignment to the `USHORT` field `string.Length`.

The intended code is:

```c
string.Length = (USHORT)((wcslen(string.Buffer) + 1) * sizeof(WCHAR));
```

For the hard-coded literal `L"Aishwarya\0\0"` this causes no runtime harm, but the pattern
is incorrectly re-used across the codebase.  Any caller that replaces the literal with a
longer, externally-supplied string would trigger real truncation.

### Impact

An over-size `Length` field in a `UNICODE_STRING` passed to kernel string routines
(e.g. `RtlCopyUnicodeString`) can cause out-of-bounds reads or writes.

### Recommended Fix

```c
// Apply the cast OUTSIDE the entire arithmetic expression:
string.Length = (USHORT)((wcslen(string.Buffer) + 1) * sizeof(WCHAR));
```

Or use the safe helper:

```c
SIZE_T byteLen;
RtlSizeTMult(wcslen(string.Buffer) + 1, sizeof(WCHAR), &byteLen);
// then validate byteLen <= USHORT_MAX before the cast
string.Length = (USHORT)byteLen;
```

---

## INT-02

| Field | Detail |
|-------|--------|
| **File** | `storage/iscsi/src/client/wmisample.c` |
| **Lines** | 5723, 5741, 5743, 5745, 5856, 5863, 5873, 5875 |
| **Severity** | High |
| **Type** | wcslen() result silently truncated to USHORT |

### Vulnerable Code

```c
// lines 5723, 5741-5745
USHORT convertedLength;
...
convertedLength = (USHORT)wcslen(IScsiConnection->ISCSISession->TargetName);
(PUCHAR)currentPos = (PUCHAR)uniCodeString + convertedLength * sizeof(WCHAR);
maxBufferSize = (sizeof(uniCodeString) / sizeof(WCHAR)) - convertedLength;
```

```c
// lines 5856, 5863, 5873-5875
USHORT convertedLength;
...
convertedLength = (USHORT)wcslen(IScsiSession->TargetName);
...
(PUCHAR)currentPos = (PUCHAR)uniCodeString + convertedLength * sizeof(WCHAR);
maxBufferSize = (sizeof(uniCodeString) / sizeof(WCHAR)) - convertedLength;
```

### Description

`wcslen()` returns `size_t` (a 64-bit value on 64-bit Windows). Assigning it to a `USHORT`
silently discards the upper bits.  If `TargetName` contains more than 32 767 wide characters,
`convertedLength` wraps to a small positive value, causing:

1. `currentPos` to point into the **wrong** location in `uniCodeString` (too close to the start).
2. `maxBufferSize` to be computed as an **artificially large** number (since `convertedLength`
   is too small), so subsequent `AsciiStringToWideCharString` calls write beyond the end of
   `uniCodeString`.

### Impact

Kernel-mode out-of-bounds stack or pool write.  An attacker controlling the iSCSI target name
(e.g. via a malicious iSCSI target or crafted WMI input) could achieve kernel memory corruption.

### Recommended Fix

```c
SIZE_T convertedLength;   // use SIZE_T, not USHORT
convertedLength = wcslen(IScsiConnection->ISCSISession->TargetName);
if (convertedLength > MAXUSHORT / sizeof(WCHAR)) {
    return STATUS_INVALID_PARAMETER;
}
```

---

## INT-03

| Field | Detail |
|-------|--------|
| **File** | `bluetooth/serialhcibus/io.c` |
| **Line** | 1181 |
| **Severity** | High |
| **Type** | Integer overflow in allocation size |

### Vulnerable Code

```c
// lines 1172-1188
__inline
PHCI_PACKET_ENTRY
HLP_CreatePacketEntry(
    _In_ ULONG  _PacketLength,
    _In_reads_bytes_(_PacketLength) PUCHAR _Packet
    )
{
    PHCI_PACKET_ENTRY  PacketEntry = NULL;

    PacketEntry = (PHCI_PACKET_ENTRY)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(HCI_PACKET_ENTRY) + _PacketLength,   // <-- potential wrap
        POOLTAG_BTHSERIALHCIBUSSAMPLE);
    if (PacketEntry != NULL) {
        InitializeListHead(&PacketEntry->DataEntry);
        RtlCopyMemory(PacketEntry->Packet, _Packet, _PacketLength);  // <-- subsequent OOB write
        PacketEntry->PacketLen = _PacketLength;
    }
    return PacketEntry;
}
```

### Description

`ExAllocatePool2` accepts a `SIZE_T` size parameter.  The expression
`sizeof(HCI_PACKET_ENTRY) + _PacketLength` is computed in `SIZE_T` arithmetic, but because
`_PacketLength` is a `ULONG`, if an attacker can supply `_PacketLength = 0xFFFFFFFF - sizeof(HCI_PACKET_ENTRY) + 1`
the addition wraps to a small value (e.g. 1 or 0).  The kernel then allocates a very small pool
block.  The immediately following `RtlCopyMemory(PacketEntry->Packet, _Packet, _PacketLength)`
copies `_PacketLength` (= ~4 GB) bytes starting at the under-allocated buffer, corrupting the
non-paged pool.

### Impact

Non-paged pool corruption; potential kernel code execution or Denial of Service (BSOD).

### Recommended Fix

Use `RtlUlongAdd` or `RtlSizeTAdd` to perform checked arithmetic before passing the size to
the allocator:

```c
SIZE_T allocationSize;
NTSTATUS safeStatus = RtlSizeTAdd(sizeof(HCI_PACKET_ENTRY),
                                  (SIZE_T)_PacketLength,
                                  &allocationSize);
if (!NT_SUCCESS(safeStatus)) {
    return NULL;
}
PacketEntry = (PHCI_PACKET_ENTRY)ExAllocatePool2(
    POOL_FLAG_NON_PAGED,
    allocationSize,
    POOLTAG_BTHSERIALHCIBUSSAMPLE);
```

---

## INT-04

| Field | Detail |
|-------|--------|
| **File** | `general/pcidrv/kmdf/HW/nic_req.c` |
| **Line** | 1247 |
| **Severity** | Low |
| **Type** | Multiplication result cast to USHORT without overflow guard |

### Vulnerable Code

```c
FdoData->NonTxCmdBlock->NonTxCb.Multicast.McCount =
    (USHORT)(FdoData->MCAddressCount * ETH_LENGTH_OF_ADDRESS);
```

`MCAddressCount` is bounded by `NIC_MAX_MCAST_LIST` (an NDIS-defined constant, typically 32)
and `ETH_LENGTH_OF_ADDRESS` is 6, so the product is at most 192—well within `USHORT`.
However, the bound is enforced only via `ASSERT` (line 382):

```c
ASSERT(FdoData->MCAddressCount <= NIC_MAX_MCAST_LIST);
```

`ASSERT` macros are **stripped in release builds**, meaning the overflow guard disappears in
production binaries.

### Impact

If `MCAddressCount` is corrupted (e.g. due to an earlier memory corruption) and the assert is
absent, the USHORT `McCount` field receives a truncated value, potentially causing the hardware
command to address the wrong number of multicast MAC addresses.

### Recommended Fix

```c
// Replace the ASSERT-only guard with a runtime check:
if (FdoData->MCAddressCount > NIC_MAX_MCAST_LIST) {
    return STATUS_INVALID_PARAMETER;
}
FdoData->NonTxCmdBlock->NonTxCb.Multicast.McCount =
    (USHORT)(FdoData->MCAddressCount * ETH_LENGTH_OF_ADDRESS);
```
