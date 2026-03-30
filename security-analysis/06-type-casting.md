# Type Casting Vulnerabilities

---

## CAST-01

| Field | Detail |
|-------|--------|
| **File** | `serial/VirtualSerial2/device.c` |
| **Lines** | 173–183 |
| **Severity** | Medium |
| **Type** | Potential USHORT overflow before bounds check |

### Vulnerable Code

```c
// lines 173-183
#pragma warning(suppress: 6054 26035)
symbolicLinkName.Length = (USHORT)((wcslen(comPort.Buffer) * sizeof(wchar_t))
                            + sizeof(SYMBOLIC_LINK_NAME_PREFIX) - sizeof(UNICODE_NULL));

if (symbolicLinkName.Length >= symbolicLinkName.MaximumLength) {
    Trace(TRACE_LEVEL_ERROR,
          "Error: Buffer overflow when creating COM port name. Size"
          " is %d, buffer length is %d",
          symbolicLinkName.Length, symbolicLinkName.MaximumLength);
    status = STATUS_BUFFER_OVERFLOW;
    goto Exit;
}
```

### Description

The expression inside the cast is computed as a `SIZE_T` (64-bit on 64-bit Windows):

```
value = wcslen(comPort.Buffer) * sizeof(wchar_t)
        + sizeof(SYMBOLIC_LINK_NAME_PREFIX)
        - sizeof(UNICODE_NULL)
```

This value is then cast to `USHORT` (16-bit, max 65 535).  If `value > 65 535`, the cast
silently truncates the upper bits, producing a small (possibly 0) `USHORT`.

The subsequent bounds check at line 177:

```c
if (symbolicLinkName.Length >= symbolicLinkName.MaximumLength)
```

operates on the **already-truncated** `USHORT` value.  If truncation produced a small number,
the check succeeds (no overflow reported), and the driver proceeds to use the incorrect
`Length` field.  This can cause:

1. `wcscpy_s` at line 185 to copy more characters than `Length` suggests, potentially
   writing past the declared length of the `symbolicLinkName` buffer (which is sized on the
   non-truncated maximum).
2. `IoCreateSymbolicLink` to receive a `UNICODE_STRING` with incorrect `Length`, which
   can lead to truncated symbol names or kernel assertion failures.

The `#pragma warning(suppress: 6054 26035)` comment notes that the code suppresses
Code Analysis warnings about the source string not being null-terminated — but a missing
null termination and an overflow-before-check are distinct issues.

For typical COM port names ("COM1"…"COM256"), this overflow cannot happen.  However, if
`comPort.Buffer` is ever populated from an external source (registry, user-mode argument,
PnP string), the assumption fails.

### Impact

Incorrect `UNICODE_STRING.Length` field in a symbolic link creation call.  In the worst
case, `IoCreateSymbolicLink` uses a corrupt length and either fails with an obscure error
or creates a symbol with a truncated name, opening a namespace collision attack.

### Recommended Fix

Perform the overflow check **before** casting, using the full `SIZE_T` value:

```c
SIZE_T rawLength = (wcslen(comPort.Buffer) * sizeof(wchar_t))
                   + sizeof(SYMBOLIC_LINK_NAME_PREFIX)
                   - sizeof(UNICODE_NULL);

if (rawLength > MAXUSHORT) {
    status = STATUS_INVALID_PARAMETER;
    goto Exit;
}

symbolicLinkName.Length = (USHORT)rawLength;

if (symbolicLinkName.Length >= symbolicLinkName.MaximumLength) {
    status = STATUS_BUFFER_OVERFLOW;
    goto Exit;
}
```
