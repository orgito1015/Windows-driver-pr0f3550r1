# Logic Bugs

---

## LOGIC-01

| Field | Detail |
|-------|--------|
| **File** | `simbatt/func/miniclass.c` |
| **Lines** | 957–1013 |
| **Severity** | Low |
| **Type** | Missing `break` before `default` label causes implicit fall-through |

### Vulnerable Code

```c
// Outer switch on IoControlCode (lines 857-1013)
switch (IoControlCode) {
    ...
    case IOCTL_SIMBATT_SET_DEVICE_NAME:
    case IOCTL_SIMBATT_SET_MANUFACTURE_NAME:
    case IOCTL_SIMBATT_SET_SERIAL_NUMBER:
    case IOCTL_SIMBATT_SET_UNIQUE_ID:
            TempStatus = WdfRequestRetrieveInputBuffer(...);

        if (NT_SUCCESS(TempStatus) && ...) {
            ...
            if (DestinationString != NULL) {
                WdfWaitLockAcquire(DevExt->StateLock, NULL);
                SimBattUpdateTag(DevExt);
                Status = SimBattSetBatteryString(String, DestinationString);
                WdfWaitLockRelease(DevExt->StateLock);
            }
        }
        // <-- NO break here!

    default:
        break;
}
```

### Description

The four string-setting IOCTL cases (`IOCTL_SIMBATT_SET_DEVICE_NAME`,
`IOCTL_SIMBATT_SET_MANUFACTURE_NAME`, `IOCTL_SIMBATT_SET_SERIAL_NUMBER`,
`IOCTL_SIMBATT_SET_UNIQUE_ID`) share a combined handler block that ends at line 1009.
There is **no `break` statement** between the end of this shared block and the
`default:` label at line 1011.

**Current behaviour**: the `default:` case only contains `break;`, so fall-through is
harmless today.

**Risk**: any future developer adding logic to the `default:` case (e.g., logging an
unsupported IOCTL code, setting an error status, or performing cleanup) will
**inadvertently** apply that logic to all four string-setting IOCTLs as well, without any
compiler warning in most configurations.  This is a maintenance time-bomb.

A secondary observation: `SaveSimBattStateToRegistry(Device, &DevExt->State)` at line 1019
is called unconditionally after the switch, even when the `default` case is hit for a
genuinely unsupported IOCTL.  This causes an unnecessary registry write on every
unrecognized control code.

### Impact

- **Low (current)**: no exploitable impact with the present `default: break;` body.
- **Latent defect**: future code changes to `default` will silently affect the
  string-setting IOCTLs, potentially executing security-sensitive cleanup operations in the
  wrong context.
- **Performance**: redundant registry write for unsupported IOCTLs.

### Recommended Fix

Add an explicit `break` before the `default:` label:

```c
    case IOCTL_SIMBATT_SET_UNIQUE_ID:
        TempStatus = WdfRequestRetrieveInputBuffer(...);
        if (NT_SUCCESS(TempStatus) && ...) {
            ...
        }
        break;   // <-- add this

    default:
        break;
}
```

Also guard the registry save so it only runs when the IOCTL was actually processed:

```c
    if (NT_SUCCESS(Status) && IoControlCode != IOCTL_SIMBATT_GET_MAXCHARGINGCURRENT) {
        SaveSimBattStateToRegistry(Device, &DevExt->State);
    }
```
