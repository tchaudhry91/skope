const std = @import("std");
const Io = std.Io;
const log = std.log.scoped(.config);

pub const Config = struct {
    window_seconds: u32 = 60,
    egress: ?std.json.Value = null,
};

pub fn parseConfig(io: Io, arena: std.mem.Allocator, config_file: []const u8) !Config {
    const contents = try std.Io.Dir.cwd().readFileAlloc(io, config_file, arena, .limited(1 << 20));
    var cfg = try std.json.parseFromSliceLeaky(Config, arena, contents, .{});
    if (cfg.window_seconds < 1) {
        log.warn("changed minimum window to 1 second to avoid excessive overhead", .{});
        cfg.window_seconds = 1;
    }
    return cfg;
}
