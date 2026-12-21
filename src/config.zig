const std = @import("std");
const Io = std.Io;

pub const Config = struct {
    window_seconds: ?u32 = null,
    egress: std.json.Value,
};

pub fn parseConfig(io: Io, arena: std.mem.Allocator, config_file: []const u8) !Config {
    const contents = try std.Io.Dir.cwd().readFileAlloc(io, config_file, arena, .limited(1 << 20));
    defer arena.free(contents);

    return std.json.parseFromSliceLeaky(Config, arena, contents, .{});
}
