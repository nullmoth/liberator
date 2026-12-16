// swiftc -target arm64-apple-macosx27.2 -O swift_iterator.swift -o /tmp/iterator
// Run through the WindowManager host. Also compare with a native x86_64 build.
import Darwin

final class State {
    static var live = 0
    let count: Int
    init(_ count: Int) { self.count = count; State.live += 1 }
    deinit { State.live -= 1 }
}

struct Item {
    let a, b, c, d: Int
    let state: State
}

@inline(never) func sequence(_ n: Int) -> AnySequence<Item> {
    let state = State(n)
    return AnySequence {
        var i = 0
        return AnyIterator<Item> {
            defer { i += 1 }
            guard i < state.count else { return nil }
            return Item(a: i, b: i + 4, c: i + 5, d: i + 6, state: state)
        }
    }
}

// Exercise both early exit and exhaustion. Each iterator owns a fresh context.
@inline(never) func probe<S: Sequence>(_ input: S, _ target: Int) -> Int where S.Element == Item {
    var sum = 0
    let found = input.contains { item in
        sum += item.a + item.b + item.c + item.d + item.state.count
        return item.a == target
    }
    return found ? sum : -sum
}

@inline(never) func loop(_ count: Int) -> Int {
    var total = 0
    for i in 0..<count { total += probe(sequence(13), i % 14) }
    return total
}

guard loop(100) == 23384 else { exit(1) }
var before = rusage(), after = rusage()
getrusage(RUSAGE_SELF, &before)
let total = loop(2800)
getrusage(RUSAGE_SELF, &after)
let faults = after.ru_minflt - before.ru_minflt
print("sum", total, "live", State.live, "faults", faults)
guard total == 665600, State.live == 0 else { exit(2) }
// On 26B123 the original host faults about 24k times, the typed path about 6k.
guard faults < 14000 else { exit(3) }
