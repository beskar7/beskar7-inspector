# Console output

The inspector prints one line per step to every active console (each device in
`/sys/class/tty/console/active`), so the VGA remote view and the serial console
show the same thing:

```
[    4.812] beskar7: network: DHCP lease 10.0.0.17/24 on eno1 from 10.0.0.1, gateway 10.0.0.1, 1 DNS servers
[    5.604] beskar7: inspect: report accepted
[    5.711] beskar7: bootstrap: not ready yet (callback returned HTTP 404), next try in 5s (1795s left)
[   41.230] beskar7: image: 1.2 GiB / 4.0 GiB (30%), 48.0 MiB/s
```

The timestamp is the same monotonic clock the kernel stamps its own messages with.
The word after `beskar7:` is the step: `boot`, `modules`, `network`, `inspect`,
`disk`, `callback`, `bootstrap`, `image`, `deploy`, `esp` or `clean`. Image
progress is printed at most every 5 seconds, because serial is slow.

To see the output on a serial console, the kernel cmdline needs a `console=` for
it, e.g. `console=tty0 console=ttyS0,115200n8`. beskar7 renders one per entry of
`spec.inspector.console` on the `PhysicalHost`. It also renders `loglevel=5`,
which keeps the kernel's print of its cmdline, token included, off the consoles
while kernel warnings, such as missing firmware, still show; it does not hide the
inspector's lines.

`beskar7.debug=true` adds detail: each NIC and disk the probe found, why each disk
candidate was skipped, each kernel module, each DHCP message, and each callback
request with its status and duration.

No line ever carries the bearer token, the bootstrap user-data, the network data
or the raw cmdline. Callback requests are logged by method and route only, never
headers or bodies, and image URLs lose their userinfo and query string. Log
records from dependencies (`ureq`, `rustls`) are dropped.
