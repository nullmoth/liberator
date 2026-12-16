// swiftc -O -target arm64-apple-macosx27.2 -parse-as-library swift_witness.swift -o /tmp/witness
// Run under the WindowManager host, then repeat for x86_64 without the host.
import Darwin

private var destroyed = 0
private final class Ref {
    let number: Int
    init(_ n: Int) { number = n }
    deinit { destroyed += 1 }
}
private enum Entry {
    case ref(Ref, Int)
    case name(String)
    case none
}
private struct Payload<T> {
    var value: T
    var other: Entry?
}

@inline(never) @_optimize(none)
private func check<T>(_ item: T, _ n: Int) -> Int {
    var table = [Int:T]()
    for i in 0..<n { table[i] = item }
    table.reserveCapacity(2 * n)
    var copy = table
    copy.reserveCapacity(3 * n)
    var hits = 0
    for i in 0..<n {
        if table.removeValue(forKey: i) != nil { hits += 1 }
        if copy[i] != nil { hits += 1 }
    }
    return hits
}
@inline(never)
private func run(_ count: Int) -> Int {
    let token = Ref(33)
    let value = Entry.ref(token, 9)
    let packet = Payload(value: value, other: .name("a long-lived string in a Swift dictionary"))
    let one = check(Optional<Entry>.some(value), count)
    let two = check(packet, count)
    let three = check(Optional<Payload<Entry>>.none, count)
    guard case .ref(let other, 9) = packet.value, other === token, other.number == 33 else { return -1 }
    return one + two + three
}
@main struct Check {
    static func main() {
        var old = rusage()
        var new = rusage()
        let n = 256
        guard run(16) == 96, destroyed == 1 else { exit(2) }
        getrusage(RUSAGE_SELF, &old)
        let start = clock_gettime_nsec_np(CLOCK_MONOTONIC)
        let checksum = run(n)
        let dt = clock_gettime_nsec_np(CLOCK_MONOTONIC) - start
        getrusage(RUSAGE_SELF, &new)
        print("items", n, "ns", dt, "faults", new.ru_minflt-old.ru_minflt, "check", checksum, "destroyed", destroyed)
        guard checksum == 6*n, destroyed == 2 else { exit(3) }
    }
}
