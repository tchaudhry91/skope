const std = @import("std");
const Io = std.Io;

const log = std.log.scoped(.emit);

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
    otlp: OtlpEmitter,

    pub fn emit(self: *Emitter, record: Record) !void {
        switch (self.*) {
            .stdout => |w| try writeStdout(w, record),
            .otlp => |*e| try e.emit(record),
        }
    }

    pub fn flush(self: *Emitter) !void {
        switch (self.*) {
            .stdout => |w| try w.flush(),
            .otlp => |*e| try e.flush(),
        }
    }

    pub fn deinit(self: *Emitter) void {
        switch (self.*) {
            .stdout => {},
            .otlp => |*e| e.deinit(),
        }
    }
};

pub const OtlpBatch = struct {
    buf: Io.Writer.Allocating,
    jw: ?std.json.Stringify = null,
    current_scope: ?[]const u8 = null,

    pub fn init(allocator: std.mem.Allocator) OtlpBatch {
        return .{
            .buf = std.Io.Writer.Allocating.init(allocator),
        };
    }

    pub fn deinit(self: *OtlpBatch) void {
        self.buf.deinit();
    }

    pub fn reset(self: *OtlpBatch) void {
        self.buf.clearRetainingCapacity();
        self.jw = null;
        self.current_scope = null;
    }

    pub fn add(self: *OtlpBatch, record: Record) Io.Writer.Error!void {
        if (self.jw == null) {
            self.jw = .{ .writer = &self.buf.writer };
            try openEnvelope(&self.jw.?);
            try openScope(&self.jw.?, record.scope);
            self.current_scope = record.scope;
        }
        const jw = &self.jw.?;
        if (!std.mem.eql(u8, record.scope, self.current_scope.?)) {
            // finish up scope to-do
            try jw.endArray();
            try jw.endObject();
            try openScope(jw, record.scope);
            self.current_scope = record.scope;
        }
        try writeOtlpLogRecord(jw, record);
    }

    pub fn finish(self: *OtlpBatch) Io.Writer.Error!?[]const u8 {
        if (self.jw == null) {
            return null;
        }
        const jw = &self.jw.?;
        try jw.endArray();
        try jw.endObject(); // scope closed
        try jw.endArray();
        try jw.endObject();
        try jw.endArray();
        try jw.endObject(); // Batch closed!
        self.jw = null;
        self.current_scope = null;
        return self.buf.written();
    }
};

pub const OtlpEmitter = struct {
    client: std.http.Client,
    endpoint: []const u8,
    batch: OtlpBatch,
    timeout: Io.Duration,
    batch_size_bytes: u64 = 64 * 1024, // 64kB chunks
    window_failed: bool = false,

    pub fn init(io: Io, allocator: std.mem.Allocator, endpoint: []const u8) OtlpEmitter {
        return .{
            .client = .{
                .allocator = allocator,
                .io = io,
                .connection_pool = .{ .free_size = 0 },
            },
            .endpoint = endpoint,
            .batch = OtlpBatch.init(allocator),
            .timeout = .fromSeconds(5),
        };
    }

    pub fn deinit(self: *OtlpEmitter) void {
        self.client.deinit();
        self.batch.deinit();
    }

    pub fn emit(self: *OtlpEmitter, record: Record) !void {
        if (self.window_failed) {
            return;
        }
        try self.batch.add(record);
        if (self.batch.buf.written().len > self.batch_size_bytes) {
            // send this one out
            try self.sendBatch();
        }
    }

    pub fn flush(self: *OtlpEmitter) !void {
        defer self.window_failed = false;
        if (self.window_failed) {
            return;
        }
        try self.sendBatch();
    }

    fn sendBatch(self: *OtlpEmitter) !void {
        defer self.batch.reset();
        const body = try self.batch.finish() orelse return;
        const io = self.client.io;

        const Outcome = union(enum) {
            fetch: std.http.Client.FetchError!std.http.Client.FetchResult,
            deadline: Io.Cancelable!void,
        };

        var buf: [2]Outcome = undefined;
        var sel = Io.Select(Outcome).init(io, &buf);

        defer sel.cancelDiscard();

        try sel.concurrent(.fetch, std.http.Client.fetch, .{
            &self.client,
            .{
                .location = .{ .url = self.endpoint },
                .method = .POST,
                .payload = body,
                .keep_alive = false,
                .headers = .{ .content_type = .{ .override = "application/json" } },
            },
        });

        try sel.concurrent(.deadline, Io.sleep, .{
            io,
            self.timeout,
            .awake,
        });

        switch (try sel.await()) {
            .fetch => |fetch_res| {
                const res = fetch_res catch |err| {
                    log.err("error while POST on OTLP endpoint {s}: Got {t}", .{ self.endpoint, err });
                    self.window_failed = true;
                    return;
                };
                if (res.status.class() != .success) {
                    self.window_failed = true;
                    log.err("error while POST on OTLP endpoint {s}: Got {d}", .{ self.endpoint, @backingInt(res.status) });
                }
            },
            .deadline => |sleep_res| {
                self.window_failed = true;
                sleep_res catch return;
                log.err("OTLP POST timeout to endpoint:{s}", .{self.endpoint});
            },
        }
    }
};

// zig fmt: off
fn openEnvelope(jw: *std.json.Stringify) Io.Writer.Error!void {
    try jw.beginObject();                 // {
    try jw.objectField("resourceLogs");   //   "resourceLogs":
    try jw.beginArray();                  //   [
    try jw.beginObject();                 //     {
    try jw.objectField("resource");       //       "resource":
    try jw.beginObject();                 //       {
    try jw.objectField("attributes");     //         "attributes":
    try jw.beginArray();                  //         [
    try jw.beginObject();                 //           {
    try jw.objectField("key");            //             "key":
    try jw.write("service.name");         //               "service.name",
    try jw.objectField("value");          //             "value":
    try jw.beginObject();                 //             {
    try jw.objectField("stringValue");    //               "stringValue":
    try jw.write("skope");                //                 "skope"
    try jw.endObject();                   //             }
    try jw.endObject();                   //           }
    try jw.endArray();                    //         ]
    try jw.endObject();                   //       }
    try jw.objectField("scopeLogs");      //       "scopeLogs":
    try jw.beginArray();                  //       [
}

fn openScope(jw: *std.json.Stringify, scope: []const u8) Io.Writer.Error!void {
    try jw.beginObject();                     //         {
    try jw.objectField("scope");              //           "scope":
    try jw.beginObject();                     //           {
    try jw.objectField("name");               //             "name":
    try jw.write(scope);                      //               "<scope>"
    try jw.endObject();                       //           },
    try jw.objectField("logRecords");         //           "logRecords":
    try jw.beginArray();                      //           [
}
// zig fmt: on

pub fn writeOtlpLogRecord(jw: *std.json.Stringify, record: Record) Io.Writer.Error!void {
    try jw.beginObject();
    try jw.objectField("timeUnixNano");
    try jw.print("\"{d}\"", .{record.ts.toNanoseconds()});

    try jw.objectField("attributes");
    try jw.beginArray();
    for (record.attrs) |attr| {
        try jw.beginObject();
        try jw.objectField("key");
        try jw.write(attr.key);
        try jw.objectField("value");
        try jw.beginObject();
        switch (attr.value) {
            .string => |s| {
                try jw.objectField("stringValue");
                try jw.write(s);
            },
            .int => |n| {
                try jw.objectField("intValue");
                try jw.print("\"{d}\"", .{n});
            },
            .uint => |n| {
                try jw.objectField("intValue");
                try jw.print("\"{d}\"", .{n});
            },
            .boolean => |b| {
                try jw.objectField("boolValue");
                try jw.write(b);
            },
        }
        try jw.endObject();
        try jw.endObject();
    }
    try jw.endArray();
    try jw.endObject();
}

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

test "writeOtlpLogRecord" {
    var buf: [1024]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var jw: std.json.Stringify = .{ .writer = &w };

    const attrs = [_]Attr{
        .{ .key = "destination.ip", .value = .{ .string = "1.1.1.1" } },
        .{ .key = "destination.port", .value = .{ .uint = 443 } },
        .{ .key = "offset", .value = .{ .int = -7 } },
        .{ .key = "private", .value = .{ .boolean = false } },
    };
    const rec: Record = .{
        .ts = Io.Timestamp.fromNanoseconds(1_700_000_000 * std.time.ns_per_s),
        .scope = "egress",
        .attrs = &attrs,
    };

    try writeOtlpLogRecord(&jw, rec);

    const expected =
        "{\"timeUnixNano\":\"1700000000000000000\",\"attributes\":[" ++
        "{\"key\":\"destination.ip\",\"value\":{\"stringValue\":\"1.1.1.1\"}}," ++
        "{\"key\":\"destination.port\",\"value\":{\"intValue\":\"443\"}}," ++
        "{\"key\":\"offset\",\"value\":{\"intValue\":\"-7\"}}," ++
        "{\"key\":\"private\",\"value\":{\"boolValue\":false}}" ++
        "]}";
    try std.testing.expectEqualStrings(expected, w.buffered());
}

test "OtlpBatch" {
    const testing = std.testing;
    var batch = OtlpBatch.init(testing.allocator);
    defer batch.deinit();

    // 1. Empty window produces null (no HTTP POST needed).
    try testing.expectEqual(@as(?[]const u8, null), try batch.finish());

    const ts1 = Io.Timestamp.fromNanoseconds(1_700_000_000 * std.time.ns_per_s);
    const ts2 = Io.Timestamp.fromNanoseconds(1_700_000_001 * std.time.ns_per_s);

    // 2. Two egress records + one dns record -> two scopeLogs entries.
    const a1 = [_]Attr{.{ .key = "destination.ip", .value = .{ .string = "1.1.1.1" } }};
    const a2 = [_]Attr{.{ .key = "destination.ip", .value = .{ .string = "8.8.8.8" } }};
    const a3 = [_]Attr{.{ .key = "qname", .value = .{ .string = "example.com" } }};

    try batch.add(.{ .ts = ts1, .scope = "egress", .attrs = &a1 });
    try batch.add(.{ .ts = ts1, .scope = "egress", .attrs = &a2 });
    try batch.add(.{ .ts = ts2, .scope = "dns", .attrs = &a3 });

    const body1 = (try batch.finish()).?;
    const expected1 =
        "{\"resourceLogs\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"skope\"}}]},\"scopeLogs\":[" ++
        "{\"scope\":{\"name\":\"egress\"},\"logRecords\":[" ++
        "{\"timeUnixNano\":\"1700000000000000000\",\"attributes\":[{\"key\":\"destination.ip\",\"value\":{\"stringValue\":\"1.1.1.1\"}}]}," ++
        "{\"timeUnixNano\":\"1700000000000000000\",\"attributes\":[{\"key\":\"destination.ip\",\"value\":{\"stringValue\":\"8.8.8.8\"}}]}" ++
        "]}," ++
        "{\"scope\":{\"name\":\"dns\"},\"logRecords\":[" ++
        "{\"timeUnixNano\":\"1700000001000000000\",\"attributes\":[{\"key\":\"qname\",\"value\":{\"stringValue\":\"example.com\"}}]}" ++
        "]}" ++
        "]}]}";
    try testing.expectEqualStrings(expected1, body1);

    // 3. Reset and reuse the same buffer for a second window.
    batch.reset();
    try testing.expectEqual(@as(?[]const u8, null), try batch.finish());

    try batch.add(.{ .ts = ts2, .scope = "egress", .attrs = &a1 });
    const body2 = (try batch.finish()).?;
    const expected2 =
        "{\"resourceLogs\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"skope\"}}]},\"scopeLogs\":[" ++
        "{\"scope\":{\"name\":\"egress\"},\"logRecords\":[" ++
        "{\"timeUnixNano\":\"1700000001000000000\",\"attributes\":[{\"key\":\"destination.ip\",\"value\":{\"stringValue\":\"1.1.1.1\"}}]}" ++
        "]}" ++
        "]}]}";
    try testing.expectEqualStrings(expected2, body2);
}
