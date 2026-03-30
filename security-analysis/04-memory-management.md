# Memory Management Issues

---

## MEM-01

| Field | Detail |
|-------|--------|
| **File** | `general/event/wdm/event.c` |
| **Lines** | 268–270, 292–299 |
| **Severity** | Medium |
| **Type** | Quota-charged allocation freed with non-quota-aware function |

### Vulnerable Code

```c
// IRP_MJ_CREATE handler (lines 268-290)
case IRP_MJ_CREATE:
    fileContext = ExAllocatePoolQuotaZero(
                     NonPagedPool | POOL_QUOTA_FAIL_INSTEAD_OF_RAISE,
                     sizeof(FILE_CONTEXT),
                     TAG);

    if (NULL == fileContext) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        break;
    }
    IoInitializeRemoveLock(&fileContext->FileRundownLock, TAG, 0, 0);
    irpStack->FileObject->FsContext = (PVOID)fileContext;
    status = STATUS_SUCCESS;
    break;

// IRP_MJ_CLOSE handler (lines 292-300)
case IRP_MJ_CLOSE:
    fileContext = irpStack->FileObject->FsContext;
    ExFreePoolWithTag(fileContext, TAG);    // <-- correct, but see below
    status = STATUS_SUCCESS;
    break;
```

### Description

`ExAllocatePoolQuotaZero` is a **quota-aware** allocator: it charges the pool quota to the
calling process.  The corresponding quota-aware free function is `ExFreePoolWithTag` — which
is actually the correct function to use, as it reads the quota information from the pool
block header and properly refunds the quota.  This part of the code is **correct**.

However, the concern is that `fileContext` is stored in `irpStack->FileObject->FsContext`
after a successful IRP_MJ_CREATE, then retrieved and freed in IRP_MJ_CLOSE.  The code does
**not** set `FsContext = NULL` after the free:

```c
case IRP_MJ_CLOSE:
    fileContext = irpStack->FileObject->FsContext;
    ExFreePoolWithTag(fileContext, TAG);
    // FsContext still holds the freed pointer!
    status = STATUS_SUCCESS;
    break;
```

If any code path reads `FsContext` after the IRP_MJ_CLOSE completes (e.g., a race between
a concurrent read IRP and the close), it will dereference a freed pool pointer — a
**use-after-free** vulnerability.

Additionally, the allocation in IRP_MJ_CREATE does not validate that `FsContext` is
already NULL before overwriting it (the `ASSERT` at line 282 is stripped in release
builds):

```c
// line 282
ASSERT(irpStack->FileObject->FsContext == NULL);  // stripped in retail
irpStack->FileObject->FsContext = (PVOID) fileContext;
```

If IRP_MJ_CREATE is called twice on the same file object (unexpected but not impossible
under adversarial conditions), the first context pointer is leaked and the second one
overwrites it.

### Impact

- **Use-after-free**: racing IRP completion after close can access freed pool memory,
  potentially leading to kernel memory corruption.
- **Memory leak**: double-create on the same file object leaks the first allocation.

### Recommended Fix

```c
// IRP_MJ_CLOSE: clear FsContext after free
case IRP_MJ_CLOSE:
    fileContext = irpStack->FileObject->FsContext;
    irpStack->FileObject->FsContext = NULL;   // <-- prevent dangling pointer
    ExFreePoolWithTag(fileContext, TAG);
    status = STATUS_SUCCESS;
    break;
```

```c
// IRP_MJ_CREATE: harden the duplicate-create guard
case IRP_MJ_CREATE:
    if (irpStack->FileObject->FsContext != NULL) {
        // Unexpected double-create; fail gracefully
        status = STATUS_INVALID_DEVICE_STATE;
        break;
    }
    fileContext = ExAllocatePoolQuotaZero(...);
    ...
```
