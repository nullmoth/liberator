import Darwin

private enum Flag {
    case enabled, disabled, tracking
}
private enum Item {
    case token(Flag)
    case name(String)
    case none
}

@inline(never)
private func check<T>(_ item: T, _ count: Int, _ name: String) {
    let m = Mirror(reflecting: item)
    guard m.children.count == count else { exit(1) }
    if let first = m.children.first, first.label != name { exit(2) }
}

@main enum Check {
    static func main() {
        let obj = Item.name("Object retained by projection")
        var before = rusage(), after = rusage()
        for i in 0..<1025 {
            if i == 1 { getrusage(RUSAGE_SELF, &before) }
            check(obj, 1, "name")
            check(Item.token(.enabled), 1, "token")
            check(Item.none, 0, "")
            check(Flag.tracking, 0, "")
        }
        getrusage(RUSAGE_SELF, &after)
        guard case .name(let s) = obj, s == "Object retained by projection" else { exit(3) }
        let faults = after.ru_minflt - before.ru_minflt
        print("enum projections 1024 faults", faults)
        #if CHECK_BOUND_WITNESSES
        guard faults < 512 else { exit(4) }
        #endif
    }
}
