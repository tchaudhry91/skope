const libbpf = @import("libbpf");

const bpfz = @import("bpfz.zig");
const std = @import("std");

pub const EGRESS = "egress";
pub const EGRESS_MAP = "egress_map";
pub const MAX_KEYS = 16384;

pub const EgressKey = extern struct {
    cgroup_id: u64,
    dst_ip_be: u32,
    dst_port_be: u16,
    _pad: u16 = 0,
};

pub const EgressVal = extern struct {
    bytes: u64,
};

// One drained row: the key that was in the map, and the value read from it.
// Never passed to the kernel itself, so it needs no fixed layout.
pub const EgressEntry = struct {
    key: EgressKey,
    val: EgressVal,
};

comptime {
    if (@sizeOf(EgressKey) != 16) @compileError("EgressKey is not exactly 16 bytes");
    if (@sizeOf(EgressVal) != 8) @compileError("EgressVal is not exactly 8 bytes");
}

pub fn drainEgressMap(p: *bpfz.Probe, sink: *[MAX_KEYS]EgressEntry) !u32 {
    var index: u32 = 0;
    var total: u32 = 0;
    var key: EgressKey = std.mem.zeroes(EgressKey);
    var next_key: EgressKey = undefined;

    const map = libbpf.bpf_object__find_map_by_name(p.obj, EGRESS_MAP);
    if (map == null) {
        return error.FailedToLoadMap;
    }

    while (index < MAX_KEYS) {
        const rc = libbpf.bpf_map__get_next_key(map, &key, &next_key, @sizeOf(EgressKey));
        if (rc < 0) {
            break;
        }
        sink[index] = .{ .key = next_key, .val = .{ .bytes = 0 } };
        index += 1;
        key = next_key;
    }
    if (index == 0) {
        return 0;
    }
    total = index;
    index = 0;
    while (index < total) {
        var val: EgressVal = .{ .bytes = 0 };
        _ = libbpf.bpf_map__lookup_elem(map, &sink[index].key, @sizeOf(EgressKey), &val, @sizeOf(EgressVal), 0); // failed lookup is accepted as 0 bytes
        sink[index].val = val;
        _ = libbpf.bpf_map__delete_elem(map, &sink[index].key, @sizeOf(EgressKey), 0);
        index += 1;
    }
    return total;
}
