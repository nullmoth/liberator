import Foundation
import Darwin

private let token = NSObject()
private final class ViewProbe: NSObject {
    var layers = 0
    var flips = 0
    @objc dynamic var layer: NSObject {
        layers += 1
        return token
    }
    @objc dynamic var isFlipped: Bool {
        flips += 1
        return flips & 1 == 1
    }
}

@_silgen_name("read_views")
private func readViews(_ object: AnyObject, _ expected: AnyObject) -> Int32

@main struct CheckViews {
    static func main() {
        let probe = ViewProbe()
        var old = rusage(), new = rusage()
        getrusage(RUSAGE_SELF, &old)
        let success = readViews(probe, token)
        getrusage(RUSAGE_SELF, &new)
        print("view checks", success, "faults", new.ru_minflt - old.ru_minflt)
        guard probe.layers == 2000 && probe.flips == 2000 && success == 2000 else { exit(3) }
        #if CHECK_BOUND_WITNESSES
        guard new.ru_minflt - old.ru_minflt < 1000 else { exit(4) }
        #endif
    }
}
