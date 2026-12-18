import Foundation

/// How long one unlock keeps a vault open: the choices, how to say them, and
/// when the "Keep open" banner appears.
enum UnlockWindow {
    /// The windows the Settings tab offers, in minutes.
    static let choices = [1, 2, 3, 4, 5, 10, 15, 30, 60]

    /// "1 minute", "5 minutes".
    static func text(minutes m: Int) -> String { m == 1 ? "1 minute" : "\(m) minutes" }

    /// Seconds before the lock that the "Keep open" banner appears: two
    /// minutes, or the last quarter of the window when that is shorter, so a
    /// 1-4 minute window doesn't open with the banner already showing.
    static func bannerLead(windowMinutes: Int) -> Int {
        min(120, max(1, windowMinutes) * 60 / 4)
    }

    static func showsBanner(secondsLeft: Int, windowMinutes: Int) -> Bool {
        secondsLeft <= bannerLead(windowMinutes: windowMinutes)
    }
}
