import XCTest
@testable import DSVPN

final class M0SkeletonTests: XCTestCase {
    func testAppIdentityFallbackVersionSyncedToV5() {
        XCTAssertEqual(AppIdentity.fallbackVersion, "5.0.0")
    }

    func testInMemorySecretStoreCRUD() throws {
        let store: any SecretStoring = InMemorySecretStore()
        XCTAssertNil(try store.readSecret(account: "glados.node.1"))

        let payload = Data("test-secret-token".utf8)
        try store.writeSecret(payload, account: "glados.node.1")
        XCTAssertEqual(try store.readSecret(account: "glados.node.1"), payload)

        let updated = Data("updated-secret-token".utf8)
        try store.writeSecret(updated, account: "glados.node.1")
        XCTAssertEqual(try store.readSecret(account: "glados.node.1"), updated)

        try store.deleteSecret(account: "glados.node.1")
        XCTAssertNil(try store.readSecret(account: "glados.node.1"))
    }
}
