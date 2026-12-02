//! By convention, root.zig is the root source file when making a package.
const std = @import("std");
const Io = std.Io;

const bpf_connect_bytes = @embedFile("connect.bpf.o");

/// This is a documentation comment to explain the `printAnotherMessage` function below.
///
/// Accepting an `Io.Writer` instance is a handy way to write reusable code.
pub fn printAnotherMessage(writer: *Io.Writer) Io.Writer.Error!void {
    try writer.print("Run `zig build test` to run the tests.\n", .{});
}

pub fn add(a: i32, b: i32) i32 {
    return a + b;
}

test "basic add functionality" {
    try std.testing.expect(add(3, 7) == 10);
}

test "bpf object is embedded" {
    try std.testing.expect(bpf.connect_object.len > 0);
    try std.testing.expectEqualSlices(u8, "ELF", bpf.connect_object[1..4]);
}

/// The embedded BPF object. Kept alive by a comptime assertion so that the
/// bytes always end up in the binary, even before the loader uses them.
pub const bpf = struct {
    pub const connect_object = bpf_connect_bytes;
    comptime {
        if (connect_object.len < 1024) @compileError("BPF object looks truncated");
        if (!std.mem.eql(u8, connect_object[1..4], "ELF")) @compileError("BPF object is not ELF");
    }
};
