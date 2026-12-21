const libbpf = @import("libbpf");

const bpfz = @import("bpfz.zig");
const std = @import("std");
const log = std.log.scoped(.egress);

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
    const map = libbpf.bpf_object__find_map_by_name(p.obj, EGRESS_MAP);
    if (map == null) {
        return error.FailedToLoadMap;
    }

    // Phase 1: collect every key. Do not delete while walking; get_next_key
    // misbehaves when keys vanish underneath it.
    var count: u32 = 0;
    var cur_key: ?*const anyopaque = null;
    while (count < MAX_KEYS) {
        const rc = libbpf.bpf_map__get_next_key(map, cur_key, &sink[count].key, @sizeOf(EgressKey));
        if (rc < 0) {
            // std.os.linux.errno, not std.posix.errno: with libc linked, posix.errno
            // assumes the C -1/errno convention, while libbpf returns -errno directly.
            const err = std.os.linux.errno(rc);
            if (err != .NOENT) {
                log.err("get_next_key failed: {t} ({d})", .{ err, rc });
            }
            break;
        }
        cur_key = &sink[count].key;
        count += 1;
    }

    // Phase 2: read each value, delete the key, and compact surviving rows to
    // the front of the sink. A failed lookup is not emitted as a fabricated
    // zero-byte row.
    var out: u32 = 0;
    var i: u32 = 0;
    while (i < count) : (i += 1) {
        var val: EgressVal = .{ .bytes = 0 };
        const lookup_rc = libbpf.bpf_map__lookup_elem(map, &sink[i].key, @sizeOf(EgressKey), &val, @sizeOf(EgressVal), 0);
        const del_rc = libbpf.bpf_map__delete_elem(map, &sink[i].key, @sizeOf(EgressKey), 0);
        if (del_rc < 0) {
            const err = std.os.linux.errno(del_rc);
            log.err("delete_elem failed: {t} ({d})", .{ err, del_rc });
        }
        if (lookup_rc < 0) {
            const err = std.os.linux.errno(lookup_rc);
            log.err("lookup_elem failed: {t} ({d})", .{ err, lookup_rc });
            continue;
        }
        sink[out].key = sink[i].key;
        sink[out].val = val;
        out += 1;
    }
    return out;
}
