import XCTest
@testable import FireemuTesting

final class TestWorldTests: XCTestCase {
    func testEndpointParsingAndOptionsDefaults() {
        let opts = TestWorldOptions()
        XCTAssertEqual(opts.projectId, "demo-fireemu")
        XCTAssertEqual(opts.services, ["auth", "firestore", "storage"])
    }
}
