# Windows Driver Samples – Security Analysis

This folder documents vulnerabilities and bugs found in the Windows Driver Samples repository
through manual code review and static analysis.

## Scope

The analysis covers all driver categories in this repository:

| Category | Folder |
|----------|--------|
| General drivers | `general/` |
| Audio/AV streaming | `audio/`, `avstream/` |
| Bluetooth | `bluetooth/` |
| File systems | `filesys/` |
| HID | `hid/` |
| Network (NDIS/WLAN) | `network/` |
| Power management | `powerlimit/`, `pofx/` |
| Serial | `serial/` |
| Simulated battery | `simbatt/` |
| Smart card | `smartcrd/` |
| Storage / iSCSI | `storage/` |
| USB | `usb/` |

## Finding Index

| ID | Category | File | Severity | Summary |
|----|----------|------|----------|---------|
| [INT-01](01-integer-overflows.md#int-01) | Integer Overflow | `general/toaster/…/wmi.c:313` | Medium | Operator-precedence cast yields wrong USHORT length |
| [INT-02](01-integer-overflows.md#int-02) | Integer Overflow | `storage/iscsi/…/wmisample.c:5741,5863` | High | wcslen() result silently truncated to USHORT |
| [INT-03](01-integer-overflows.md#int-03) | Integer Overflow | `bluetooth/serialhcibus/io.c:1181` | High | Unchecked addition before ExAllocatePool2 |
| [INT-04](01-integer-overflows.md#int-04) | Integer Overflow | `general/pcidrv/…/nic_req.c:1247` | Low | Multiplication cast to USHORT without overflow guard |
| [BUF-01](02-buffer-operations.md#buf-01) | Buffer Operation | `powerlimit/plpolicy/plpolicy.c:117` | Medium | Over-reads source buffer by copying MaximumLength instead of Length |
| [BUF-02](02-buffer-operations.md#buf-02) | Buffer Operation | `filesys/cdfs/deviosup.c:769,801,833` | Medium | LONGLONG-to-ULONG cast before subtraction; unguarded negative input |
| [API-01](03-unsafe-apis.md#api-01) | Unsafe API | `network/wlan/WDI/HAL/phydm/phydm_debug.h:243` | Medium | Macro wraps bare `sscanf` without bounds |
| [API-02](03-unsafe-apis.md#api-02) | Unsafe API | `storage/iscsi/…/wmisample.c:4324,4449` | Low | Deprecated `ExAllocatePoolWithTag` instead of `ExAllocatePool2` |
| [MEM-01](04-memory-management.md#mem-01) | Memory Management | `general/event/wdm/event.c:297` | Medium | FsContext not cleared after free; dangling pointer + potential double-create leak |
| [IOCTL-01](05-ioctl-vulnerabilities.md#ioctl-01) | IOCTL | `general/ioctl/wdm/sys/sioctl.c:394` | Medium | User buffer read before MDL lock (TOCTOU in METHOD_NEITHER) |
| [CAST-01](06-type-casting.md#cast-01) | Type Casting | `serial/VirtualSerial2/device.c:174` | Medium | USHORT cast happens before bounds check; truncation bypasses guard |
| [LOGIC-01](07-logic-bugs.md#logic-01) | Logic Bug | `simbatt/func/miniclass.c:1009` | Low | Missing `break` causes fall-through to `default` |

## Document List

| File | Contents |
|------|----------|
| [01-integer-overflows.md](01-integer-overflows.md) | INT-01 through INT-04 |
| [02-buffer-operations.md](02-buffer-operations.md) | BUF-01 through BUF-02 |
| [03-unsafe-apis.md](03-unsafe-apis.md) | API-01 through API-02 |
| [04-memory-management.md](04-memory-management.md) | MEM-01 |
| [05-ioctl-vulnerabilities.md](05-ioctl-vulnerabilities.md) | IOCTL-01 |
| [06-type-casting.md](06-type-casting.md) | CAST-01 |
| [07-logic-bugs.md](07-logic-bugs.md) | LOGIC-01 |
| [SUMMARY.md](SUMMARY.md) | Executive summary and remediation priorities |

## Severity Ratings

| Rating | Criteria |
|--------|----------|
| **Critical** | Directly exploitable in typical deployment, leads to privilege escalation or arbitrary code execution |
| **High** | Exploitable under realistic conditions; kernel memory corruption or information disclosure |
| **Medium** | Requires non-trivial preconditions; still represents a clear defect |
| **Low** | Defensive-depth or best-practice violation; low likelihood of direct exploitation |

## Methodology

1. Full recursive scan of `*.c` and `*.h` files using `ripgrep` pattern matching for
   known-dangerous patterns (`sscanf`, `strcpy`, `(USHORT)(…*…)`, bare arithmetic on sizes, etc.)
2. Manual inspection of all flagged locations to remove false positives.
3. Cross-reference with Windows Driver Kit (WDK) documentation and Microsoft SDL guidance.
