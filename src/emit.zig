const std = @import("std");
const Io = std.Io;

pub const Value = union(enum) {
    string: []const u8,
    int: i64,
    uint: u64,
    boolean: bool,
};

pub const Attr = struct {
    key: []const u8,
    value: Value,
};

pub const Record = struct {
    ts: Io.Timestamp,
    scope: []const u8,
    attrs: []const Attr,
};

pub const Emitter = union(enum) {
    stdout: *Io.Writer,

    pub fn emit(self: *Emitter, record: Record) !void {
        switch (self.*) {
            .stdout => |w| try writeStdout(w, record),
        }
    }

    pub fn flush(self: *Emitter) !void {
        switch (self.*) {
            .stdout => |w| try w.flush(),
        }
    }
};

pub fn writeStdout(writer: *Io.Writer, record: Record) Io.Writer.Error!void {
    var jw: std.json.Stringify = .{ .writer = writer };
    try jw.beginObject();
    try jw.objectField("ts");
    try jw.write(record.ts.toSeconds());
    try jw.objectField("scope");
    try jw.write(record.scope);
    for (record.attrs) |attr| {
        try jw.objectField(attr.key);
        switch (attr.value) {
            .string => try jw.write(attr.value.string),
            .int => try jw.write(attr.value.int),
            .uint => try jw.write(attr.value.uint),
            .boolean => try jw.write(attr.value.boolean),
        }
    }
    try jw.endObject();
    try writer.writeByte('\n');
}

test "writeStdout" {
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);

    const attrs = [_]Attr{
        .{ .key = "destination.ip", .value = .{ .string = "1.1.1.1" } },
        .{ .key = "destination.port", .value = .{ .uint = 443 } },
        .{ .key = "offset", .value = .{ .int = -7 } },
        .{ .key = "private", .value = .{ .boolean = false } },
        .{ .key = "quoted", .value = .{ .string = "a\"b\\c" } },
    };
    const rec: Record = .{
        .ts = Io.Timestamp.fromNanoseconds(1_700_000_000 * std.time.ns_per_s),
        .scope = "egress",
        .attrs = &attrs,
    };

    try writeStdout(&w, rec);

    const expected =
        "{\"ts\":1700000000,\"scope\":\"egress\",\"destination.ip\":\"1.1.1.1\",\"destination.port\":443,\"offset\":-7,\"private\":false,\"quoted\":\"a\\\"b\\\\c\"}\n";
    try std.testing.expectEqualStrings(expected, w.buffered());
}
