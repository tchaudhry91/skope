//! By convention, root.zig is the root source file when making a package.
const std = @import("std");
const Io = std.Io;
const log = std.log.scoped(.argus);
pub const config = @import("config.zig");
pub const bpfz = @import("bpfz.zig");
pub const egress = @import("egress.zig");
pub const cgroup = @import("cgroup.zig");
pub const emit = @import("emit.zig");

pub fn start(io: Io, arena: std.mem.Allocator, conf: config.Config, emitter: *emit.Emitter) !void {
    // Parse Sub Configs
    var egress_monitor: ?egress.Monitor = null;
    const egress_conf = try egress.parseConfig(arena, conf.egress);
    if (egress_conf.enabled) {
        egress_monitor = try egress.Monitor.init(io, egress_conf);
    } else {
        log.info("egress monitor disabled", .{});
    }
    defer if (egress_monitor) |*m| m.deinit() catch {};

    var window_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer window_arena.deinit();

    while (true) {
        defer _ = window_arena.reset(.retain_capacity);
        try io.sleep(.fromSeconds(conf.window_seconds), .awake);
        const cgmap = try cgroup.scan(io, window_arena.allocator(), "/sys/fs/cgroup/");
        const ts = Io.Timestamp.now(io, .real);
        const window_seconds = conf.window_seconds;

        // Run Egress Monitor
        var egress_count: u32 = 0;
        if (egress_monitor) |*m| {
            egress_count = try m.emitRecords(&cgmap, ts, window_seconds, emitter);
        }
        try emitter.flush();
        log.info("window flushed: egress={d} cgroups={d}", .{ egress_count, cgmap.map.count() });
    }
}

test {
    std.testing.refAllDecls(@This());
}
