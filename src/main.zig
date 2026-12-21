const std = @import("std");
const Io = std.Io;

const argus = @import("argus");

const config = @import("config.zig");

pub fn main(init: std.process.Init) !void {
    const arena: std.mem.Allocator = init.arena.allocator();

    const args = try init.minimal.args.toSlice(arena);

    const io = init.io;

    var stdout_buffer: [1024]u8 = undefined;
    var stdout_file_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const stdout_writer = &stdout_file_writer.interface;

    var stderr_buffer: [1024]u8 = undefined;
    var stderr_file_writer: Io.File.Writer = .init(.stderr(), io, &stderr_buffer);
    const stderr_writer = &stderr_file_writer.interface;

    defer stdout_writer.flush() catch {}; // Don't forget to flush!
    defer stderr_writer.flush() catch {};

    var config_file: []const u8 = "/etc/argus.json";
    var conf: config.Config = undefined;

    const user_args = args[1..];
    for (user_args, 0..) |arg, i| {
        if (std.mem.eql(u8, arg, "--version")) {
            try printVersion(stdout_writer);
            return;
        }
        if (std.mem.eql(u8, arg, "--help")) {
            try printUsage(stdout_writer);
            return;
        }
        if (std.mem.eql(u8, arg, "--config")) {
            // check existence of next element too
            if (i + 1 >= user_args.len) {
                try printUsage(stderr_writer);
                return error.MissingConfigPath;
            }
            config_file = user_args[i + 1];
            break;
        }
        try printUsage(stderr_writer);
        return error.UnknownArgument;
    }
    conf = try config.parseConfig(io, arena, config_file);

    try argus.startEgress(io);
}

pub fn printVersion(stdout: *std.Io.Writer) !void {
    _ = try stdout.write("v-development\n");
}

pub fn printUsage(stdout: *std.Io.Writer) !void {
    _ = try stdout.write(
        \\argus — per-pod internet egress observability
        \\
        \\Usage:
        \\  argus [options]
        \\
        \\Options:
        \\  --help            Show this help and exit
        \\  --version         Show version and exit
        \\  --config <path>   Path to the config file
        \\
    );
}
