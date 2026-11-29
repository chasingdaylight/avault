const std = @import("std");

const Context = @import("Context.zig");
const Secrets = @import("Secrets.zig");
const parse = @import("cli/parse.zig");
const usage = @import("cli/usage.zig");
const decrypt = @import("commands/decrypt.zig");
const encrypt = @import("commands/encrypt.zig");
const identity_list = @import("commands/identity_list.zig");
const random_text = @import("commands/random_text.zig");
const mirror = @import("mirror/__root__.zig");

const version = @import("build_options").version;

const Status = enum(u8) { ok = 0, failed = 1, misuse = 2 };

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const argv = try init.minimal.args.toSlice(arena);
    var ctx: Context = .{ .io = init.io, .arena = arena, .gpa = init.gpa, .environ = init.environ_map };

    const parsed = switch (try parse.parse(arena, argv[1..])) {
        .ok => |p| p,
        .misuse => |problem| {
            ctx.raw(try arena.print("avault: {s}\nRun 'avault --help' for usage.\n", .{problem}));
            std.process.exit(@backingInt(Status.misuse));
        },
    };
    ctx.verbose = parsed.global.verbose;
    ctx.debug("build info: version=v{s}", .{version});

    run(ctx, parsed) catch |err| switch (err) {
        error.Reported => std.process.exit(@backingInt(Status.failed)),
        else => |e| return e,
    };
}

fn run(ctx: Context, parsed: @import("cli/options.zig").Parsed) !void {
    const global = parsed.global;
    switch (parsed.command) {
        .help => |topic| {
            const text = if (topic) |t| usage.forCommand(t) orelse
                return ctx.fail("unknown help topic \"{s}\"", .{t}) else usage.overview;
            try ctx.stdout(text);
        },
        .version => try ctx.stdout("avault v" ++ version ++ "\n"),
        .encrypt => |o| try encrypt.run(ctx, try Secrets.load(ctx, global, .{}), o),
        .decrypt => |o| try decrypt.run(ctx, try Secrets.load(ctx, global, .{}), o),
        .random_text_encrypt => |o| try random_text.run(ctx, try Secrets.load(ctx, global, .{}), o),
        .identity_list => |o| try identity_list.run(ctx, try Secrets.load(ctx, global, .{ .prompt = false }), o),
        .mirror => |o| try mirror.run(ctx, global, o),
    }
}

test {
    _ = @import("cli/parse.zig");
    _ = @import("Secrets.zig");
    _ = @import("_test/paths.zig");
    _ = @import("mirror/__root__.zig");
    _ = @import("vault");
}
