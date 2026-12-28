//! By convention, root.zig is the root source file when making a package.
const std = @import("std");
const Io = std.Io;
pub const config = @import("config.zig");
pub const bpfz = @import("bpfz.zig");
pub const egress = @import("egress.zig");
pub const cgroup = @import("cgroup.zig");
pub const emit = @import("emit.zig");

const egress_bpf_bytes = @embedFile("egress.bpf.o");

pub fn start(io: Io, arena: std.mem.Allocator, conf: config.Config) !void {

    // Egress
    const egress_conf = try egress.parseConfig(arena, conf.egress);
    if (egress_conf.enabled) {
        var p = try bpfz.load(egress_bpf_bytes);
        defer p.deinit() catch {};
        try egress.populateIgnoreMap(&p, egress_conf);
        try p.attach(io, egress.EGRESS);
        var sink: [egress.MAX_KEYS]egress.EgressEntry = undefined;
        var window_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer window_arena.deinit();
        while (true) {
            defer _ = window_arena.reset(.retain_capacity);
            try io.sleep(.fromSeconds(conf.window_seconds), .awake);
            const total = try egress.drainEgressMap(&p, &sink);
            const cgmap = try cgroup.scan(io, window_arena.allocator(), "/sys/fs/cgroup/");
            std.debug.print("Total Entries:{d}\n", .{total});
            for (0..total) |i| {
                // dst_ip_be is 4 bytes in network order (big-endian); print them in
                // memory order, most significant octet first: a.b.c.d.
                const ip: [4]u8 = @bitCast(sink[i].key.dst_ip_be);
                // dst_port_be is 2 bytes in network order; swap into host order for printing.
                const port = @byteSwap(sink[i].key.dst_port_be);
                std.debug.print("{d}.{d}.{d}.{d}:{d}  cgroup={f}  bytes={d}\n", .{
                    ip[0], ip[1],                                ip[2],             ip[3],
                    port,  cgmap.resolve(sink[i].key.cgroup_id), sink[i].val.bytes,
                });
            }
        }
    }
}

test {
    std.testing.refAllDecls(@This());
}
