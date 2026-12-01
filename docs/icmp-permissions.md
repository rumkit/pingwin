[← Back to the README](../README.md)

# How ICMP permissions work

pingwin sends ICMP echo requests **without** raw sockets. It opens an
unprivileged ICMP *datagram* socket (`SOCK_DGRAM`, `IPPROTO_ICMP`): the kernel
builds and parses the ICMP headers, and allows this only for processes whose group
is inside the sysctl `net.ipv4.ping_group_range` (it also covers IPv6). That is why
the container needs **no `NET_RAW` capability** and no root: the compose example
drops every capability and sets the sysctl for the container's network namespace
instead:

```yaml
sysctls:
  net.ipv4.ping_group_range: "0 2147483647"
cap_drop: [ALL]
```

With `docker run` the same is `--sysctl net.ipv4.ping_group_range="0 2147483647"
--cap-drop ALL`. If the group is not allowed, the ping fails with `socket_error`
and this message:

```text
cannot open an ICMP socket: permission denied. pingwin uses unprivileged ICMP
datagram sockets, which Linux only allows for groups listed in the sysctl
net.ipv4.ping_group_range (it also covers IPv6). Allow all groups with `sysctl -w
net.ipv4.ping_group_range="0 2147483647"` on the host, or `--sysctl
net.ipv4.ping_group_range="0 2147483647"` on `docker run`.
```

Newer Docker versions already default the sysctl to an open range inside
containers; the explicit setting keeps it working on older engines and documents
the requirement. Try it with `pingwin probe <host>` (see [Probing a host
manually](cli.md#probing-a-host-manually)).
