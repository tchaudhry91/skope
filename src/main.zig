const std = @import("std");
const Io = std.Io;

const argus = @import("argus");
const build_options = @import("build_options");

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

    var config_file: ?[]const u8 = null;
    var otlp_endpoint: ?[]const u8 = null;

    const user_args = args[1..];
    var i: usize = 0;
    while (i < user_args.len) : (i += 1) {
        const arg = user_args[i];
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
            i += 1;
            config_file = user_args[i];
            continue;
        }
        if (std.mem.eql(u8, arg, "--otlp-endpoint")) {
            if (i + 1 >= user_args.len) {
                try printUsage(stderr_writer);
                return error.MissingOTLPEndpoint;
            }
            i += 1;
            otlp_endpoint = user_args[i];
            continue;
        }
        try printUsage(stderr_writer);
        return error.UnknownArgument;
    }
    const conf: argus.config.Config = if (config_file) |path|
        try argus.config.parseConfig(io, arena, path)
    else
        .{};

    var emitter: argus.emit.Emitter = if (otlp_endpoint) |url| .{ .otlp = .init(io, init.gpa, url) } else .{ .stdout = stdout_writer };
    defer emitter.deinit();

    try printBanner(stderr_writer, config_file, conf, otlp_endpoint);

    try argus.start(io, arena, conf, &emitter);
}

fn printBanner(
    stderr: *Io.Writer,
    config_file: ?[]const u8,
    conf: argus.config.Config,
    otlp_endpoint: ?[]const u8,
) Io.Writer.Error!void {
    try stderr.writeAll(
        \\
        \\    .-""-.
        \\   /  ()  \   argus
        \\   \  --  /   eBPF monitors
        \\    `-..-`
        \\
    );
    try stderr.print("  config : {s}\n", .{config_file orelse "defaults"});
    try stderr.print("  window : {d}s\n", .{conf.window_seconds});
    if (otlp_endpoint) |url| {
        try stderr.print("  sink   : otlp ({s})\n\n", .{url});
    } else {
        try stderr.writeAll("  sink   : stdout (json)\n\n");
    }
    try stderr.flush();
}

pub fn printVersion(stdout: *std.Io.Writer) !void {
    try stdout.print("{s}\n", .{build_options.version});
}

pub fn printUsage(stdout: *std.Io.Writer) !void {
    _ = try stdout.write(
        \\argus — per-pod internet egress observability
        \\
        \\Usage:
        \\  argus [options]
        \\
        \\Options:
        \\  --help                   Show this help and exit
        \\  --version                Show version and exit
        \\  --config <path>          Path to the config file
        \\  --otlp-endpoint <url>    OTLP/HTTP logs endpoint (default: stdout JSON)
        \\
    );
}
