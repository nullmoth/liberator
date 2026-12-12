import SwiftUI
import Darwin

private struct Sample: Equatable {
    let number: Int
    let ratio: Double
    let title: String
    let extra: String
}
private struct Marker: EnvironmentKey {
    static var defaultValue: Sample {
        Sample(number: 11, ratio: 0.5, title: "default environment value", extra: "marker")
    }
}
@inline(never)
private func read(_ values: EnvironmentValues) -> Int {
    let s = values[Marker.self]
    guard s.extra == "marker", s.ratio == 0.5, s.title == "default environment value" else { exit(2) }
    return s.number
}
// Also exercise mutating writeback through a value-type base. The getter
// uses an indirect result even though the stored field is a Double.
private struct Level {
    var storage: Double = 0
    var value: Double {
        get { storage + 1 }
        set { storage = newValue - 1 }
    }
}
@inline(never)
private func write(_ level: inout Level, _ path: WritableKeyPath<Level, Double>) {
    for i in 0..<1500 {
        let value = Double(i) + 0.25
        level[keyPath: path] = value
        guard level[keyPath: path] == value else { exit(3) }
    }
}

@main struct CheckEnvironment {
    static func main() {
        let values = EnvironmentValues()
        var level = Level()
        var sum = 0
        var old = rusage(), middle = rusage(), new = rusage()
        getrusage(RUSAGE_SELF, &old)
        for _ in 0..<2000 { sum += read(values) }
        getrusage(RUSAGE_SELF, &middle)
        write(&level, \.value)
        getrusage(RUSAGE_SELF, &new)
        guard level.storage == 1498.25 && sum == 22000 else { exit(4) }
        print("environment", sum, "faults", middle.ru_minflt - old.ru_minflt,
              "mutating path faults", new.ru_minflt - middle.ru_minflt)
        #if CHECK_BOUND_WITNESSES
        guard middle.ru_minflt - old.ru_minflt < 1000, new.ru_minflt - middle.ru_minflt < 1000
            else { exit(5) }
        #endif
    }
}
