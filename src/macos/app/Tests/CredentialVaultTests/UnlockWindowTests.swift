import XCTest
@testable import CredentialVault

final class UnlockWindowTests: XCTestCase {
    func testShortWindowsAreOffered() {
        XCTAssertEqual(UnlockWindow.choices, [1, 2, 3, 4, 5, 10, 15, 30, 60])
    }

    func testOneMinuteIsSingular() {
        XCTAssertEqual(UnlockWindow.text(minutes: 1), "1 minute")
        XCTAssertEqual(UnlockWindow.text(minutes: 2), "2 minutes")
        XCTAssertEqual(UnlockWindow.text(minutes: 60), "60 minutes")
    }

    // The banner shows in the last two minutes, or the last quarter of a
    // shorter window, never as the vault opens.
    func testBannerLead() {
        XCTAssertEqual(UnlockWindow.bannerLead(windowMinutes: 1), 15)
        XCTAssertEqual(UnlockWindow.bannerLead(windowMinutes: 2), 30)
        XCTAssertEqual(UnlockWindow.bannerLead(windowMinutes: 4), 60)
        XCTAssertEqual(UnlockWindow.bannerLead(windowMinutes: 8), 120)
        XCTAssertEqual(UnlockWindow.bannerLead(windowMinutes: 60), 120)
        for m in UnlockWindow.choices {
            XCTAssertFalse(UnlockWindow.showsBanner(secondsLeft: m * 60, windowMinutes: m), "\(m)-minute window opens with the banner")
            XCTAssertTrue(UnlockWindow.showsBanner(secondsLeft: 10, windowMinutes: m), "\(m)-minute window: no banner 10 s before the lock")
        }
        XCTAssertFalse(UnlockWindow.showsBanner(secondsLeft: 16, windowMinutes: 1))
        XCTAssertTrue(UnlockWindow.showsBanner(secondsLeft: 15, windowMinutes: 1))
        XCTAssertTrue(UnlockWindow.showsBanner(secondsLeft: 120, windowMinutes: 10))
        XCTAssertFalse(UnlockWindow.showsBanner(secondsLeft: 121, windowMinutes: 10))
    }
}
