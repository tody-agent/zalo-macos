import Testing
import Foundation
@testable import Olaz

@MainActor
@Suite struct SecurityHardeningTests {
    @Test func pathConfinementBlocksSymlinkParentAndRootDeletion() throws {
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent("olaz-sec-\(UUID())", isDirectory: true)
        let root = base.appendingPathComponent("userData", isDirectory: true)
        let outside = base.appendingPathComponent("outside", isDirectory: true)
        defer { try? fm.removeItem(at: base) }
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        try fm.createDirectory(at: outside, withIntermediateDirectories: true)

        let platform = ZaloPlatform(appVersion: "1.0", userData: root)
        #expect(platform.isWritable(root.path))
        #expect(platform.canonicalWritableItemPath(root.path) == nil)

        let insideFile = root.appendingPathComponent("note.txt").path
        #expect(platform.canonicalWritableItemPath(insideFile) != nil)

        // Symlink inside root pointing to outside directory, followed by `..` or child.
        let dirLink = root.appendingPathComponent("escape")
        try fm.createSymbolicLink(at: dirLink, withDestinationURL: outside)
        #expect(!platform.isWritable(dirLink.appendingPathComponent("pwn.txt").path))
        #expect(platform.canonicalWritableItemPath(dirLink.appendingPathComponent("pwn.txt").path) == nil)
        #expect(!platform.isWritable(dirLink.path + "/../outside-sibling.txt"))

        // Dangling symlink pointing outside root.
        let dangling = root.appendingPathComponent("dangling")
        try fm.createSymbolicLink(atPath: dangling.path, withDestinationPath: outside.appendingPathComponent("new.txt").path)
        #expect(platform.canonicalWritableItemPath(dangling.path) == nil)
    }

    @Test func cloudFilesStageBlocksTraversalAndDotfiles() throws {
        let fm = FileManager.default
        let src = fm.temporaryDirectory.appendingPathComponent("olaz-stage-src-\(UUID()).txt")
        defer { try? fm.removeItem(at: src) }
        try Data("hello".utf8).write(to: src)

        let staged = try #require(CloudFiles.stage(src, name: "..", ext: "/../../../../.zshenv"))
        defer { try? fm.removeItem(at: staged.deletingLastPathComponent()) }
        #expect(staged.path.hasPrefix(ZaloPlatform.canonicalPath(CloudFiles.stagingRoot.path) + "/"))
        #expect(!staged.lastPathComponent.hasPrefix("."))
        #expect(!staged.lastPathComponent.contains("/"))

        let dotStaged = try #require(CloudFiles.stage(src, name: ".zshrc", ext: nil))
        defer { try? fm.removeItem(at: dotStaged.deletingLastPathComponent()) }
        #expect(!dotStaged.lastPathComponent.hasPrefix("."))
    }

    @Test func setCookieParserEnforcesRFC6265() {
        let evil = URL(string: "https://evil.example/")!
        #expect(NetworkProxy.cookie(fromSetCookie: "zpw_sek=bad; Domain=.zaloapp.com; Path=/; Secure", url: evil) == nil)
        #expect(NetworkProxy.cookie(fromSetCookie: "a=b; Domain=.com; Path=/", url: URL(string: "https://foo.com/")!) == nil)
        #expect(NetworkProxy.cookie(fromSetCookie: "a=b; Domain=.com.vn; Path=/", url: URL(string: "https://foo.com.vn/")!) == nil)
        #expect(NetworkProxy.cookie(fromSetCookie: "a=b; Secure; Path=/", url: URL(string: "http://chat.zalo.me/")!) == nil)
        #expect(NetworkProxy.cookie(fromSetCookie: "__Host-s=1; Domain=.chat.zalo.me; Secure; Path=/", url: URL(string: "https://chat.zalo.me/")!) == nil)

        let valid = NetworkProxy.cookie(
            fromSetCookie: "zpw_sek=ok; Domain=.chat.zalo.me; Path=/; Secure; HttpOnly; SameSite=None",
            url: URL(string: "https://tt-chat1-wpa.chat.zalo.me/")!
        )
        #expect(valid?.domain == ".chat.zalo.me")
    }

    @Test func destinationValidationBlocksLoopbackAndPrivateHosts() {
        for blocked in [
            "http://127.0.0.1:8080/",
            "http://localhost/",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.1/",
            "http://100.100.100.100/",
            "http://[::1]/",
        ] {
            #expect(NetworkProxy.isBlockedDestination(URL(string: blocked)!), "expected blocked: \(blocked)")
        }
        #expect(!NetworkProxy.isBlockedDestination(URL(string: "https://wpa.chat.zalo.me/")!))
    }

    @Test func cryptoBridgeRejectsMalformedAlgorithmAndBridgeSyncEnforcesToken() throws {
        let bridge = ZaloBridge()
        CryptoBridge.install(on: bridge)

        let badAlgBody = try JSONSerialization.data(withJSONObject: [
            "path": "$znode.crypto.__cipherCreate",
            "args": ["cipher", "-cbc", "0123456789abcdef", "0123456789abcdef"],
        ])
        let badAlgResp = try JSONSerialization.jsonObject(with: bridge.handleSyncRequest(badAlgBody)) as! [String: Any]
        #expect(badAlgResp["error"] as? String != nil)

        let badKeyLenBody = try JSONSerialization.data(withJSONObject: [
            "path": "$znode.crypto.__cipherCreate",
            "args": ["cipher", "aes-999-cbc", "0123456789abcdef", "0123456789abcdef"],
        ])
        let badKeyLenResp = try JSONSerialization.jsonObject(with: bridge.handleSyncRequest(badKeyLenBody)) as! [String: Any]
        #expect(badKeyLenResp["error"] as? String != nil)

        // Token enforcement when requiredToken is passed.
        let unauthBody = try JSONSerialization.data(withJSONObject: ["path": "$znode.crypto.randomBytes", "args": [4]])
        let unauthResp = try JSONSerialization.jsonObject(with: bridge.handleSyncRequest(unauthBody, requiredToken: bridge.syncToken)) as! [String: Any]
        #expect(unauthResp["error"] as? String == "unauthorized sync request")

        let headerAuthResp = try JSONSerialization.jsonObject(
            with: bridge.handleSyncRequest(unauthBody, requiredToken: bridge.syncToken, headerToken: bridge.syncToken)
        ) as! [String: Any]
        #expect(headerAuthResp["error"] == nil)

        let bodyToken = try JSONSerialization.data(withJSONObject: [
            "token": bridge.syncToken,
            "path": "$znode.crypto.randomBytes",
            "args": [4],
        ])
        let bodyAuthResp = try JSONSerialization.jsonObject(
            with: bridge.handleSyncRequest(bodyToken, requiredToken: bridge.syncToken)
        ) as! [String: Any]
        #expect(bodyAuthResp["error"] == nil)
    }

    @Test func safeStorageRoundTripsGCMAndDecryptsLegacyCBC() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("olaz-vault-\(UUID())", isDirectory: true)
        defer { try? fm.removeItem(at: root) }
        let platform = ZaloPlatform(appVersion: "1.0", userData: root)
        let vault = SafeStorage(platform: platform, masterKeyOverride: Data(repeating: 0x42, count: 32))

        _ = try vault.execute("set", ["token", "secret-value"])
        let store = platform.readStore("zsafe-storage")
        let stored = try #require((store["zsskd"] as? [String: Any])?["token"] as? String)
        #expect(stored.hasPrefix("v1:"))
        #expect(store["zsskv"] as? String == "1")
        #expect(try vault.execute("get", ["token"]) as? String == "secret-value")

        // Verify read-only compatibility with legacy unprefixed AES-256-CBC values.
        let legacyKey = Data("d9c07b9de9915af401607d3f360211ac".utf8)
        let legacyIV = Data([155, 72, 37, 195, 9, 217, 80, 42, 145, 102, 171, 75, 214, 176, 134, 18])
        let legacyCipher = try AESCBC.crypt(Data("legacy-secret".utf8), key: legacyKey, iv: legacyIV, encrypt: true)
        #expect(try vault.execute("decryptString", [legacyCipher.base64EncodedString()]) as? String == "legacy-secret")
    }

    @Test func sqliteHostDeniesAttachAndSurvivesConcurrentClose() async throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("olaz-sql-sec-\(UUID())", isDirectory: true)
        defer { try? fm.removeItem(at: root) }
        let host = SQLiteHost(root: root)
        _ = try await host.open("test", requestedVersion: 1, sessional: false)
        host.migrated("test")

        let attachTarget = root.appendingPathComponent("pwn.db").path
        var attachFailed = false
        do {
            _ = try await host.run("test", .init(query: "ATTACH DATABASE '\(attachTarget)' AS pwn", params: []))
        } catch let error as SQLiteHost.SQLiteError {
            attachFailed = error.errno == 23 // SQLITE_AUTH
        }
        #expect(attachFailed)

        var vacuumFailed = false
        do {
            _ = try await host.run("test", .init(query: "VACUUM INTO '\(attachTarget)'", params: []))
        } catch {
            vacuumFailed = true
        }
        #expect(vacuumFailed)

        await withTaskGroup(of: Void.self) { group in
            group.addTask { await host.close("test") }
            group.addTask { _ = try? await host.all("test", .init(query: "SELECT 1 AS ok", params: [])) }
            group.addTask { _ = try? await host.open("test", requestedVersion: 1, sessional: false) }
        }
        await host.closeAll()
    }

    @Test func resourceLocatorFindsAllBundledSubdirectories() {
        #expect(ResourceLocator.url(for: "vendor/libsignal-protocol.js", in: "JSModules") != nil)
        #expect(ResourceLocator.url(for: "zalo-e2ee.js", in: "JSModules") != nil)
        #expect(ResourceLocator.url(for: "bridge.js", in: "HostScripts") != nil)
        #expect(ResourceLocator.url(for: "bridge-table.json", in: "Resources") != nil)
    }
}
