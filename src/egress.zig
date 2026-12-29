const libbpf = @import("libbpf");

const bpfz = @import("bpfz.zig");
const std = @import("std");
const cgroup = @import("cgroup.zig");
const emit = @import("emit.zig");
const Io = std.Io;
const log = std.log.scoped(.egress);

const egress_bpf_bytes = @embedFile("egress.bpf.o");
pub const EGRESS = "egress";
pub const EGRESS_MAP = "egress_map";
pub const IGNORE_MAP = "ignore_cidrs_map";
pub const MAX_KEYS = 16384;

const PRIVATE_CIDR_STRS = [_][]const u8{
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "0.0.0.0/8",
};

const PRIVATE_CIDRS: [PRIVATE_CIDR_STRS.len]Cidr = blk: {
    var out: [PRIVATE_CIDR_STRS.len]Cidr = undefined;
    for (PRIVATE_CIDR_STRS, 0..) |s, i| {
        out[i] = parseCidr(s) catch unreachable;
    }
    break :blk out;
};

pub const Monitor = struct {
    p: bpfz.Probe,

    pub fn init(io: Io, conf: EgressConfig) !Monitor {
        var p = try bpfz.load(egress_bpf_bytes);
        errdefer p.deinit() catch {};
        try populateIgnoreMap(&p, conf);
        try p.attach(io, EGRESS);
        log.info("egress monitor attached ({d} ignored CIDRs)", .{conf.ignore_cidrs.len});
        return Monitor{
            .p = p,
        };
    }

    pub fn deinit(self: *Monitor) !void {
        try self.p.deinit();
    }

    pub fn emitRecords(self: *Monitor, arena: std.mem.Allocator, cgmap: *const cgroup.CgroupMap, ts: Io.Timestamp, window_seconds: u32, emitter: *emit.Emitter) !u32 {
        const sink = try arena.create([MAX_KEYS]EgressEntry);
        const total = try drainEgressMap(&self.p, sink);
        try emitEntries(sink[0..total], cgmap, ts, window_seconds, emitter);
        return total;
    }
};

pub fn emitEntries(entries: []const EgressEntry, cgmap: *const cgroup.CgroupMap, ts: Io.Timestamp, window_seconds: u32, emitter: *emit.Emitter) !void {
    for (entries) |entry| {
        const ip: [4]u8 = @bitCast(entry.key.dst_ip_be);
        var ip_buf: [15]u8 = undefined;
        const ip_str = std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}", .{
            ip[0], ip[1], ip[2], ip[3],
        }) catch unreachable;
        const port = std.mem.bigToNative(u16, entry.key.dst_port_be);
        const resolved_cg = cgmap.resolve(entry.key.cgroup_id);
        const id_attr: emit.Attr = switch (resolved_cg) {
            .host => |path| .{ .key = "host.cgroup", .value = .{ .string = path } },
            .pod => |*uid| .{ .key = "k8s.pod.uid", .value = .{ .string = uid } },
            .unknown => |id| .{ .key = "cgroup.id", .value = .{ .uint = id } },
        };

        const attrs = [_]emit.Attr{
            id_attr,
            .{ .key = "network.direction", .value = .{ .string = "egress" } },
            .{ .key = "window_seconds", .value = .{ .uint = window_seconds } },
            .{ .key = "destination.ip", .value = .{ .string = ip_str } },
            .{ .key = "destination.port", .value = .{ .uint = port } },
            .{ .key = "source.bytes", .value = .{ .uint = entry.val.bytes } },
        };

        const record: emit.Record = .{
            .scope = "egress",
            .ts = ts,
            .attrs = &attrs,
        };
        try emitter.emit(record);
    }
}

const RawEgressConfig = struct {
    enabled: bool = true,
    ignore_private: bool = true,
    ignore_cidrs: []const []const u8 = &.{},
};

pub const Cidr = extern struct {
    prefix_len: u32,
    ip: [4]u8,
};

comptime {
    if (@sizeOf(Cidr) != 8) @compileError("cidr is not exactly 8 bytes");
}

pub const EgressConfig = struct {
    ignore_cidrs: []const Cidr,
    enabled: bool = true,
};

pub fn parseConfig(arena: std.mem.Allocator, raw: ?std.json.Value) !EgressConfig {
    if (raw == null) {
        return EgressConfig{
            .enabled = true,
            .ignore_cidrs = &PRIVATE_CIDRS,
        };
    }
    const raw_cfg = try std.json.parseFromValueLeaky(RawEgressConfig, arena, raw.?, .{});

    var cidrs_len = raw_cfg.ignore_cidrs.len;
    if (raw_cfg.ignore_private) {
        cidrs_len += PRIVATE_CIDRS.len;
    }

    const cidrs = try arena.alloc(Cidr, cidrs_len);

    for (raw_cfg.ignore_cidrs, 0..) |cidr_str, i| {
        cidrs[i] = try parseCidr(cidr_str);
    }

    if (raw_cfg.ignore_private) {
        @memcpy(cidrs[raw_cfg.ignore_cidrs.len..], &PRIVATE_CIDRS);
    }

    return EgressConfig{
        .ignore_cidrs = cidrs,
        .enabled = raw_cfg.enabled,
    };
}

fn parseCidr(cidr_str: []const u8) !Cidr {
    var it = std.mem.splitScalar(u8, cidr_str, '/');
    const ip_str = it.next() orelse return error.InvalidEgressIgnoreCIDR;

    const ip = try std.Io.net.Ip4Address.parse(ip_str, 0);

    const prefix_str = it.next() orelse "32";
    if (it.next() != null) {
        return error.InvalidEgressIgnoreCIDR;
    }
    const prefix = try std.fmt.parseInt(u32, prefix_str, 10);
    if (prefix > 32) {
        return error.InvalidEgressIgnoreCIDRPrefix;
    }

    var raw_ip: u32 = @bitCast(ip.bytes); // network order right now!
    const raw_ip_original = raw_ip; // For later comparison
    raw_ip = std.mem.bigToNative(u32, raw_ip); // host order now! ready for arithmetic

    const mask_shift_bits = 32 - prefix;
    const mask: u32 = if (prefix == 0) 0 else @as(u32, 0xFFFF_FFFF) << @intCast(mask_shift_bits);
    raw_ip &= mask;
    raw_ip = std.mem.nativeToBig(u32, raw_ip);
    if (raw_ip != raw_ip_original) {
        log.warn("Host Bytes Not 0 in the CIDR:{s}. Masking them to 0.", .{cidr_str});
    }
    return Cidr{
        .prefix_len = prefix,
        .ip = @bitCast(raw_ip),
    };
}

pub fn populateIgnoreMap(p: *bpfz.Probe, conf: EgressConfig) !void {
    const ignore_cidrs_map = libbpf.bpf_object__find_map_by_name(p.obj, IGNORE_MAP);
    if (ignore_cidrs_map == null) {
        return error.FailedToLoadMap;
    }
    const dummy: u8 = 1;

    for (conf.ignore_cidrs) |*cidr| {
        const rc = libbpf.bpf_map__update_elem(ignore_cidrs_map, cidr, @sizeOf(Cidr), &dummy, @sizeOf(u8), 0);
        if (rc < 0) {
            const err = std.os.linux.errno(rc);
            log.err("Failed to insert cidr cleanly:{t} {d}", .{ err, rc });
            return error.FailedToInsertIgnoreCIDR;
        }
    }
}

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

test "parseCidr valid prefixes" {
    const testing = std.testing;

    try testing.expectEqual(Cidr{ .prefix_len = 8, .ip = .{ 10, 0, 0, 0 } }, try parseCidr("10.0.0.0/8"));
    try testing.expectEqual(Cidr{ .prefix_len = 12, .ip = .{ 172, 16, 0, 0 } }, try parseCidr("172.16.0.0/12"));
    try testing.expectEqual(Cidr{ .prefix_len = 10, .ip = .{ 100, 64, 0, 0 } }, try parseCidr("100.64.0.0/10"));
    try testing.expectEqual(Cidr{ .prefix_len = 32, .ip = .{ 169, 254, 169, 254 } }, try parseCidr("169.254.169.254/32"));
    try testing.expectEqual(Cidr{ .prefix_len = 32, .ip = .{ 169, 254, 169, 254 } }, try parseCidr("169.254.169.254"));
    try testing.expectEqual(Cidr{ .prefix_len = 0, .ip = .{ 0, 0, 0, 0 } }, try parseCidr("0.0.0.0/0"));
}

test "parseCidr masks non-zero host bits" {
    const testing = std.testing;
    const prev_level = testing.log_level;
    testing.log_level = .err;
    defer testing.log_level = prev_level;

    // Whole-byte boundary
    try testing.expectEqual(Cidr{ .prefix_len = 8, .ip = .{ 10, 0, 0, 0 } }, try parseCidr("10.1.2.3/8"));
    // Mid-byte boundaries (/12 keeps top 4 bits of octet 1; /20 keeps top 4 bits of octet 2)
    try testing.expectEqual(Cidr{ .prefix_len = 12, .ip = .{ 172, 16, 0, 0 } }, try parseCidr("172.31.5.9/12"));
    try testing.expectEqual(Cidr{ .prefix_len = 20, .ip = .{ 192, 168, 16, 0 } }, try parseCidr("192.168.31.200/20"));
    // /0 masks everything
    try testing.expectEqual(Cidr{ .prefix_len = 0, .ip = .{ 0, 0, 0, 0 } }, try parseCidr("10.0.0.1/0"));
}

test "parseCidr rejects malformed input" {
    const testing = std.testing;

    try testing.expectError(error.InvalidEgressIgnoreCIDRPrefix, parseCidr("10.0.0.0/33"));
    try testing.expectError(error.InvalidEgressIgnoreCIDR, parseCidr("10.0.0.0/8/16"));
    try testing.expectError(error.InvalidCharacter, parseCidr("10.0.0.0/"));
    try testing.expectError(error.Overflow, parseCidr("10.0.0.0/-1"));
    try testing.expectError(error.InvalidCharacter, parseCidr(" 10.0.0.0/8"));
    try testing.expectError(error.InvalidCharacter, parseCidr("10.0.0.0/8 "));
    try testing.expectError(error.Incomplete, parseCidr(""));
    try testing.expectError(error.Overflow, parseCidr("256.0.0.1/8"));
    try testing.expectError(error.NonCanonical, parseCidr("010.0.0.0/8"));
    try testing.expectError(error.Incomplete, parseCidr("10.0.0/8"));
    try testing.expectError(error.InvalidCharacter, parseCidr("not-an-ip/8"));
}

test "parseConfig decodes valid json and defaults" {
    const testing = std.testing;
    const prev_level = testing.log_level;
    testing.log_level = .err;
    defer testing.log_level = prev_level;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Explicit fields with ignore_private disabled
    {
        const raw = try std.json.parseFromSliceLeaky(
            std.json.Value,
            arena,
            \\{"enabled": false, "ignore_private": false, "ignore_cidrs": ["10.0.0.0/8", "169.254.169.254", "172.31.1.1/12"]}
        ,
            .{},
        );
        const cfg = try parseConfig(arena, raw);
        try testing.expectEqual(false, cfg.enabled);
        try testing.expectEqual(@as(usize, 3), cfg.ignore_cidrs.len);
        try testing.expectEqual(Cidr{ .prefix_len = 8, .ip = .{ 10, 0, 0, 0 } }, cfg.ignore_cidrs[0]);
        try testing.expectEqual(Cidr{ .prefix_len = 32, .ip = .{ 169, 254, 169, 254 } }, cfg.ignore_cidrs[1]);
        try testing.expectEqual(Cidr{ .prefix_len = 12, .ip = .{ 172, 16, 0, 0 } }, cfg.ignore_cidrs[2]);
    }

    // User CIDRs + default ignore_private (true)
    {
        const raw = try std.json.parseFromSliceLeaky(
            std.json.Value,
            arena,
            \\{"ignore_cidrs": ["1.1.1.0/24"]}
        ,
            .{},
        );
        const cfg = try parseConfig(arena, raw);
        try testing.expectEqual(true, cfg.enabled);
        try testing.expectEqual(@as(usize, 1 + PRIVATE_CIDRS.len), cfg.ignore_cidrs.len);
        try testing.expectEqual(Cidr{ .prefix_len = 24, .ip = .{ 1, 1, 1, 0 } }, cfg.ignore_cidrs[0]);
        try testing.expectEqualSlices(Cidr, &PRIVATE_CIDRS, cfg.ignore_cidrs[1..]);
    }

    // Defaults when empty object: enabled=true, ignore_private=true
    {
        const raw = try std.json.parseFromSliceLeaky(std.json.Value, arena, "{}", .{});
        const cfg = try parseConfig(arena, raw);
        try testing.expectEqual(true, cfg.enabled);
        try testing.expectEqualSlices(Cidr, &PRIVATE_CIDRS, cfg.ignore_cidrs);
    }
}

test "parseConfig fails loudly on typos and bad cidrs" {
    const testing = std.testing;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Typo in field name must not be silently ignored
    {
        const raw = try std.json.parseFromSliceLeaky(
            std.json.Value,
            arena,
            \\{"ignore_cdirs": ["10.0.0.0/8"]}
        ,
            .{},
        );
        try testing.expectError(error.UnknownField, parseConfig(arena, raw));
    }

    // Bad CIDR in list must fail the whole config
    {
        const raw = try std.json.parseFromSliceLeaky(
            std.json.Value,
            arena,
            \\{"ignore_cidrs": ["10.0.0.0/8", "192.168.1.0/99"]}
        ,
            .{},
        );
        try testing.expectError(error.InvalidEgressIgnoreCIDRPrefix, parseConfig(arena, raw));
    }
}
