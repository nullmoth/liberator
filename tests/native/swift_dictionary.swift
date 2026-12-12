// swiftc -O -target arm64-apple-macosx27.2 -parse-as-library swift_dictionary.swift -o /tmp/dictionary
// SWIFT_DETERMINISTIC_HASHING=1 ./a2xhost-mac /tmp/dictionary
// Compare with the same test built for x86_64. Adjacent keys collide intentionally.
import Darwin

private var hashes = 0
private var comparisons = 0

private struct Key: Hashable {
    let index: Int
    let group: Int

    @inline(never) static func == (lhs: Key, rhs: Key) -> Bool {
        comparisons += 1
        return lhs.index == rhs.index && lhs.group == rhs.group
    }

    @inline(never) func hash(into hasher: inout Hasher) {
        hashes += 1
        hasher.combine(group)
    }
}

@inline(never) @_optimize(none)
private func resize<T: Hashable>(_ keys: [T]) -> Int {
    var table: [T:Int] = [:]
    for (index, key) in keys.enumerated() { table[key] = index }
    table.reserveCapacity(2 * keys.count)
    let other = table
    table.reserveCapacity(4 * keys.count)
    var sum = 0
    for (index, key) in keys.enumerated() {
        guard let first = table.removeValue(forKey: key), let second = other[key],
              first == index, second == first else { return -1 }
        sum += first
    }
    return table.isEmpty && other.count == keys.count ? sum : -1
}

@main struct Check {
    static func main() {
        let count = 256
        let keys = (0..<count).map { Key(index: $0, group: $0 / 2) }
        guard resize(Array(keys.prefix(8))) == 28 else { exit(1) }
        hashes = 0
        comparisons = 0
        var old = rusage()
        var new = rusage()
        getrusage(RUSAGE_SELF, &old)
        let start = clock_gettime_nsec_np(CLOCK_MONOTONIC)
        let total = resize(keys)
        let duration = clock_gettime_nsec_np(CLOCK_MONOTONIC) - start
        getrusage(RUSAGE_SELF, &new)
        print("sum",total,"hashes",hashes,"equals",comparisons,"faults",new.ru_minflt-old.ru_minflt,"ns",duration)
        guard total == count*(count-1)/2, hashes >= count * 2, comparisons >= 2 * count else { exit(2) }
        // The unbridged control faults on almost every hash and equality call.
        guard new.ru_minflt - old.ru_minflt < 1000 else { exit(3) }
    }
}
