// Build at -O for the native and guest architectures. Use a diagnostic
// a2xhost-mac and ARM2X86_TRACE_TRAMP=1 to compare 160 and 640 rounds.
// The count of "native -> guest" faults should stay flat after warmup.
// A2X_CELLS_OFF=1 must give identical results through the old fault path.
import Darwin

struct MenuID: Hashable {
    let number: Int
    let title: String
}

enum Item: Hashable {
    case action(MenuID)
    case button(String, Int)
    case detail(AnyHashable)
}

// Exercise both a nested existential and direct guest witness calls.
@inline(never)
func key(_ i: Int) -> AnyHashable {
    let id = MenuID(number: i, title: "File")
    return AnyHashable(Item.detail(AnyHashable(id)))
}

@inline(never)
func equal<T: Equatable>(_ a: T, _ b: T) -> Bool { a == b }

let rounds = getenv("ROUNDS").map { Int(atoi($0)) } ?? 160
let keys = (0..<50).map(key)
let others = (0..<50).map(key)
var values = [AnyHashable: AnyHashable]()
var hits = 0
for i in 0..<rounds {
    let a = keys[i % keys.count]
    let b = others[i % keys.count]
    if equal(a, b) { hits += 1 }
    values[a] = b
    if values[b] == a { hits += 1 }
    precondition(!equal(a, keys[(i + 1) % keys.count]))
}
precondition(hits == 2 * rounds && values.count == min(50, rounds))
precondition(equal(Item.button("File", 1), .button("File", 1)))
precondition(!equal(Item.action(MenuID(number: 1, title: "File")), .detail(1)))
precondition(!equal(Optional.some(Item.detail(1)), nil))
print("rounds", rounds, "hits", hits, "items", values.count)
