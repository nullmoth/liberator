// Keep protocol dispatch generic so Swift calls the runtime witnesses.
import Darwin
#if CHECK_CONTROL_CENTER
import SwiftUI
import MenuSettings
#endif

private struct Item: Identifiable {
    let index: Int
    var id: String { "item-identifier-\(index)" }
}

@inline(never) @_optimize(none)
private func resolve<I: Identifiable>(_ x: I) -> I.ID { x.id }

#if CHECK_CONTROL_CENTER
private struct Numbers: PreferenceKey {
    static var defaultValue: [Int] { [0] }
    static func reduce(value: inout [Int], nextValue: () -> [Int]) {
        value.append(contentsOf: nextValue())
    }
}

@inline(never) @_optimize(none)
private func combine<P: PreferenceKey>(_ type: P.Type, _ next: P.Value) -> P.Value {
    var result = P.defaultValue
    P.reduce(value: &result, nextValue: { next })
    return result
}

@inline(never)
private func project(_ env: inout EnvironmentValues,
                     _ path: WritableKeyPath<EnvironmentValues, String>,
                     _ length: KeyPath<EnvironmentValues, Int>, _ i: Int) {
    let title = i & 1 == 0 ? "First long reference value" : "Second long reference value"
    env[keyPath: path] = title
    guard env[keyPath: path] == title, env[keyPath: length] == title.count else { exit(2) }
}
#endif

@main enum CheckWitnesses {
    static func main() {
        #if CHECK_CONTROL_CENTER
        var env = EnvironmentValues()
        #endif
        var before = rusage(), after = rusage()
        for i in 0..<1025 {
            if i == 1 { getrusage(RUSAGE_SELF, &before) }
            guard resolve(Item(index: i)) == "item-identifier-\(i)" else { exit(1) }
            #if CHECK_CONTROL_CENTER
            guard combine(Numbers.self, [i, i+2]) == [0, i, i+2] else { exit(3) }
            project(&env, \.menuChoice, \.menuChoiceCount, i)
            #endif
        }
        getrusage(RUSAGE_SELF, &after)
        let faults = after.ru_minflt - before.ru_minflt
        print("witness iterations 1024 faults", faults)
        #if CHECK_BOUND_WITNESSES
        // An unbound accessor faults at least once on each iteration.
        guard faults < 512 else { exit(4) }
        #endif
    }
}
