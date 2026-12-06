import Foundation
import Security
import Zsign

// Strict signing, end to end on synthetic input. Each signed result is also
// checked independently: codesign reads it, OpenSSL verifies each CMS
// signature over its code directory, and the app's seal covers the
// extension as signed (so extensions are signed before the app).

let env = ProcessInfo.processInfo.environment
let openssl = env["ZAG_OPENSSL"]!
let pki = URL(fileURLWithPath: env["ZAG_PKI"]!)
let bin = URL(fileURLWithPath: env["ZAG_BIN"]!)
let work = URL(fileURLWithPath: env["ZAG_WORK"]!)
let team = "TESTTEAM01"
let appID = "com.example.zagtest"

func data(_ name: String) -> Data { try! Data(contentsOf: pki.appendingPathComponent(name)) }
let intermediate = data("test.der")

@discardableResult
func run(_ tool: String, _ arguments: [String]) -> (status: Int32, output: String) {
	let process = Process()
	process.executableURL = URL(fileURLWithPath: tool)
	process.arguments = arguments
	let pipe = Pipe()
	process.standardOutput = pipe
	process.standardError = pipe
	try! process.run()
	let output = pipe.fileHandleForReading.readDataToEndOfFile()
	process.waitUntilExit()
	return (process.terminationStatus, String(decoding: output, as: UTF8.self))
}

func plist(_ value: Any) -> Data { try! PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0) }

/// A profile signed (CMS) by the test authority, as Apple signs real ones.
func profile(bundle: String, team profileTeam: String = team, certificates: [Data] = [data("good.der")],
			 entitlements extra: [String: Any] = [:], expires: Date = Date(timeIntervalSinceNow: 7 * 86_400),
			 edit: (inout [String: Any]) -> Void = { _ in }) -> Data {
	var entitlements: [String: Any] = [
		"application-identifier": "\(profileTeam).\(bundle)",
		"com.apple.developer.team-identifier": profileTeam,
		"get-task-allow": true,
		"keychain-access-groups": ["\(profileTeam).*"]
	]
	entitlements.merge(extra) { $1 }
	var body: [String: Any] = [
		"AppIDName": bundle, "TeamIdentifier": [profileTeam], "TeamName": "Zag Test", "Name": bundle,
		"UUID": UUID().uuidString, "CreationDate": Date(), "ExpirationDate": expires, "Version": 1,
		"DeveloperCertificates": certificates, "Entitlements": entitlements, "ProvisionedDevices": ["00000000-0000000000000000"]
	]
	edit(&body)
	return cmsSigned(plist(body))
}

/// Content signed (CMS) by the test authority, as Apple signs profiles.
func cmsSigned(_ content: Data) -> Data {
	let input = work.appendingPathComponent("p-\(UUID().uuidString).plist"), output = work.appendingPathComponent("p-\(UUID().uuidString).der")
	try! content.write(to: input)
	let result = run(openssl, ["cms", "-sign", "-nodetach", "-binary", "-outform", "DER", "-signer", pki.appendingPathComponent("test.pem").path,
							   "-inkey", pki.appendingPathComponent("test.key").path, "-in", input.path, "-out", output.path])
	precondition(result.status == 0, result.output)
	return try! Data(contentsOf: output)
}

func entitlements(_ bundle: String, _ extra: [String: Any] = [:]) -> Data {
	var value: [String: Any] = [
		"application-identifier": "\(team).\(bundle)",
		"com.apple.developer.team-identifier": team,
		"get-task-allow": true,
		"keychain-access-groups": ["\(team).\(bundle)"]
	]
	value.merge(extra) { $1 }
	return plist(value)
}

/// An app with a widget extension, a framework and a library.
func makeApp(widget: Bool = true, extra: [String] = [], widgetID: String = "\(appID).widget") -> URL {
	let app = work.appendingPathComponent("apps/\(UUID().uuidString)/Zag.app")
	func bundle(_ url: URL, _ id: String, _ exe: String, _ type: String, binary: URL) {
		try! FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
		try! plist(["CFBundleIdentifier": id, "CFBundleExecutable": exe, "CFBundleName": exe, "CFBundleVersion": "1",
					"CFBundleShortVersionString": "1.0", "CFBundlePackageType": type, "MinimumOSVersion": "16.4"]).write(to: url.appendingPathComponent("Info.plist"))
		try! FileManager.default.copyItem(at: binary, to: url.appendingPathComponent(exe))
	}
	bundle(app, appID, "Zag", "APPL", binary: bin.appendingPathComponent("exe"))
	bundle(app.appendingPathComponent("Frameworks/Kit.framework"), "\(appID).kit", "Kit", "FMWK", binary: bin.appendingPathComponent("Kit"))
	try! FileManager.default.copyItem(at: bin.appendingPathComponent("libzag.dylib"), to: app.appendingPathComponent("Frameworks/libzag.dylib"))
	if widget {
		bundle(app.appendingPathComponent("PlugIns/Widget.appex"), widgetID, "Widget", "XPC!", binary: bin.appendingPathComponent("exe"))
	}
	for path in extra {
		bundle(app.appendingPathComponent(path), "\(appID).extra", "Extra", path.hasSuffix(".appex") ? "XPC!" : "APPL", binary: bin.appendingPathComponent("exe"))
	}
	return app
}

typealias Components = [String: (provision: Data, entitlements: Data)]

func makeParts(widget: Bool = true) -> Components {
	var value: Components = ["": (profile(bundle: appID), entitlements(appID))]
	if widget { value["PlugIns/Widget.appex"] = (profile(bundle: "\(appID).widget"), entitlements("\(appID).widget")) }
	return value
}

func sign(_ app: URL, _ parts: Components, certificate: Data? = data("good.der"), key: Data? = data("good.key"),
		  signer: ((Data) -> Data?)? = nil, intermediates: [Data] = [intermediate], bundleID: String? = nil) -> String? {
	Zsign.signComponents(appPath: app.path, certificate: certificate, keyData: signer == nil ? key : nil, signer: signer,
						 components: parts, bundleIdentifier: bundleID, extraIntermediates: intermediates)
}

/// Every file in the bundle, for checking that a refused request changed nothing.
func snapshot(_ app: URL) -> [String: Data] {
	var files: [String: Data] = [:]
	for case let url as URL in FileManager.default.enumerator(at: app, includingPropertiesForKeys: nil)! {
		if let contents = try? Data(contentsOf: url) { files[url.path] = contents }
	}
	return files
}

/// The CMS signature and code directory of a binary, checked by OpenSSL.
func opensslVerifies(_ binary: URL, signer expected: Data) -> Bool {
	let bytes = try! Data(contentsOf: binary)
	guard let (cms, cd) = signatureBlobs(bytes) else { return false }
	let cmsFile = work.appendingPathComponent("cms-\(UUID().uuidString)"), cdFile = work.appendingPathComponent("cd-\(UUID().uuidString)")
	let signerFile = work.appendingPathComponent("signer-\(UUID().uuidString).pem")
	try! cms.write(to: cmsFile); try! cd.write(to: cdFile)
	let verify = run(openssl, ["cms", "-verify", "-binary", "-inform", "DER", "-in", cmsFile.path, "-content", cdFile.path,
							   "-noverify", "-signer", signerFile.path, "-out", "/dev/null"])
	let der = run(openssl, ["x509", "-in", signerFile.path, "-outform", "DER", "-out", signerFile.path + ".der"])
	return verify.status == 0 && der.status == 0 && (try? Data(contentsOf: URL(fileURLWithPath: signerFile.path + ".der"))) == expected
}

func be32(_ d: Data, _ o: Int) -> Int { d[o..<o + 4].reduce(0) { $0 << 8 | Int($1) } }
func le32(_ d: Data, _ o: Int) -> Int { d[o..<o + 4].reversed().reduce(0) { $0 << 8 | Int($1) } }

func signatureBlobs(_ d: Data) -> (cms: Data, cd: Data)? {
	let d = Data(d)
	guard le32(d, 0) == 0xfeedfacf else { return nil }
	var offset = 32
	for _ in 0..<le32(d, 16) {
		if le32(d, offset) == 0x1d {
			let base = le32(d, offset + 8)
			var blobs: [Int: Data] = [:]
			for i in 0..<be32(d, base + 8) {
				let type = be32(d, base + 12 + i * 8), at = base + be32(d, base + 16 + i * 8)
				blobs[type] = d[at..<at + be32(d, at + 4)]
			}
			guard let cms = blobs[0x10000], let cd = blobs[0] else { return nil }
			return (Data(cms.dropFirst(8)), Data(cd))
		}
		offset += le32(d, offset + 4)
	}
	return nil
}

func entitlementsBlob(_ binary: URL) -> [String: Any] {
	let d = try! Data(contentsOf: binary)
	var offset = 32
	for _ in 0..<le32(d, 16) {
		if le32(d, offset) == 0x1d {
			let base = le32(d, offset + 8)
			for i in 0..<be32(d, base + 8) where be32(d, base + 12 + i * 8) == 5 {
				let at = base + be32(d, base + 16 + i * 8)
				let blob = d[(at + 8)..<(at + be32(d, at + 4))]
				return (try? PropertyListSerialization.propertyList(from: Data(blob), format: nil)) as? [String: Any] ?? [:]
			}
		}
		offset += le32(d, offset + 4)
	}
	return [:]
}

/// A Security framework key (from the test key's PKCS #1 bytes) that signs
/// DigestInfo blocks, as a Keychain key would on the device.
func securitySigner(_ keyFile: String, calls: UnsafeMutablePointer<Int>) -> (Data) -> Data? {
	let key = SecKeyCreateWithData(data(keyFile) as CFData, [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate] as CFDictionary, nil)!
	return { digestInfo in
		calls.pointee += 1
		return SecKeyCreateSignature(key, .rsaSignatureDigestPKCS1v15Raw, digestInfo as CFData, nil) as Data?
	}
}

@main struct Tests {
	static var passed = 0
	static func check(_ value: Bool, _ label: String) {
		guard value else { fatalError("FAIL: \(label)") }
		passed += 1
		print("PASS: \(label)")
	}

	static func main() {
		setvbuf(stdout, nil, _IOLBF, 0)
		legitimate()
		rawSigner()
		identities()
		componentChecks()
		entitlementValues()
		structure()
		malformed()
		pkcs12Policy()
		print("SUCCESS: \(passed) strict signing checks passed")
	}

	static func legitimate() {
		let app = makeApp(), parts = makeParts()
		check(sign(app, parts) == nil, "an app with an extension, a framework and a library is signed")
		let widget = app.appendingPathComponent("PlugIns/Widget.appex")
		let main = run("/usr/bin/codesign", ["-dvvv", app.path]).output, ext = run("/usr/bin/codesign", ["-dvvv", widget.path]).output
		check(main.contains("Identifier=\(appID)") && main.contains("TeamIdentifier=\(team)")
			  && ext.contains("Identifier=\(appID).widget") && ext.contains("TeamIdentifier=\(team)"),
			  "codesign reads each bundle's own identifier and the team")
		for binary in [app.appendingPathComponent("Zag"), widget.appendingPathComponent("Widget"),
					   app.appendingPathComponent("Frameworks/Kit.framework/Kit"), app.appendingPathComponent("Frameworks/libzag.dylib")] {
			check(opensslVerifies(binary, signer: data("good.der")), "OpenSSL verifies \(binary.lastPathComponent)'s CMS signature, by the identity's certificate")
		}
		check(entitlementsBlob(app.appendingPathComponent("Zag"))["application-identifier"] as? String == "\(team).\(appID)"
			  && entitlementsBlob(widget.appendingPathComponent("Widget"))["application-identifier"] as? String == "\(team).\(appID).widget"
			  && entitlementsBlob(app.appendingPathComponent("Frameworks/Kit.framework/Kit")).isEmpty,
			  "the app and the extension each carry their own entitlements; the framework none")
		check((try? Data(contentsOf: widget.appendingPathComponent("embedded.mobileprovision"))) == parts["PlugIns/Widget.appex"]!.provision
			  && (try? Data(contentsOf: app.appendingPathComponent("embedded.mobileprovision"))) == parts[""]!.provision,
			  "each bundle embeds its own profile")
		let seal = (try? PropertyListSerialization.propertyList(from: Data(contentsOf: app.appendingPathComponent("_CodeSignature/CodeResources")), format: nil)) as? [String: Any]
		let sealed = ((seal?["files2"] as? [String: Any])?["PlugIns/Widget.appex/Widget"] as? [String: Any])?["hash2"] as? Data
		let actual = run("/usr/bin/shasum", ["-a", "256", widget.appendingPathComponent("Widget").path]).output.prefix(64)
		check(sealed.map { $0.map { String(format: "%02x", $0) }.joined() } == String(actual), "the app's seal covers the extension as signed (nested bundles first)")
		check(Zsign.verifyComponents(appPath: app.path, certificate: data("good.der"), components: parts) == nil, "the result verifies independently")

		var tampered = try! Data(contentsOf: widget.appendingPathComponent("Widget"))
		tampered[0x4000 - 1] ^= 0xff
		try! tampered.write(to: widget.appendingPathComponent("Widget"))
		let error = Zsign.verifyComponents(appPath: app.path, certificate: data("good.der"), components: parts) ?? ""
		check(error.contains("PlugIns/Widget.appex") && error.contains("does not match"), "a changed byte of code is found")

		let renamed = makeApp()
		var newParts: Components = ["": (profile(bundle: "com.example.renamed"), entitlements("com.example.renamed")),
									"PlugIns/Widget.appex": (profile(bundle: "com.example.renamed.widget"), entitlements("com.example.renamed.widget"))]
		check(sign(renamed, newParts, bundleID: "com.example.renamed") == nil
			  && run("/usr/bin/codesign", ["-dvvv", renamed.appendingPathComponent("PlugIns/Widget.appex").path]).output.contains("Identifier=com.example.renamed.widget"),
			  "with a new bundle ID, the extension's ID follows and matches its profile")
		newParts["PlugIns/Widget.appex"] = (profile(bundle: "\(appID).widget"), entitlements("\(appID).widget"))
		check(sign(makeApp(), newParts, bundleID: "com.example.renamed")?.contains("another App ID") == true,
			  "a profile for the extension's old ID is refused after renaming")
	}

	static func rawSigner() {
		var calls = 0
		let app = makeApp(), parts = makeParts()
		let error = sign(app, parts, key: nil, signer: securitySigner("good.pkcs1.der", calls: &calls))
		check(error == nil && calls >= 4, "a Security framework key signs through the callback (no key data given to Zsign)")
		check(opensslVerifies(app.appendingPathComponent("Zag"), signer: data("good.der"))
			  && Zsign.verifyComponents(appPath: app.path, certificate: data("good.der"), components: parts) == nil,
			  "the callback's signatures verify")

		var otherCalls = 0
		let wrong = sign(makeApp(), parts, key: nil, signer: securitySigner("other.pkcs1.der", calls: &otherCalls)) ?? ""
		check(wrong.contains("did not verify"), "signatures from another key are caught by the output check")
		check(sign(makeApp(), parts, key: nil, signer: { _ in nil })?.contains("Signing failed") == true, "a signer that refuses fails the signing")
		check(sign(makeApp(), parts, key: nil, signer: { _ in Data(count: 16) })?.contains("Signing failed") == true, "a malformed signature fails the signing")
		check(sign(makeApp(), parts, certificate: nil, key: nil, signer: { _ in nil })?.contains("needs its certificate") == true, "a signer needs its certificate")
	}

	static func identities() {
		let parts = makeParts()
		let fake = sign(makeApp(widget: false), ["": (profile(bundle: appID, certificates: [data("fake.der")]), entitlements(appID))],
						certificate: data("fake.der"), key: data("fake.key"), intermediates: []) ?? ""
		check(fake.contains("not issued by a supported Apple"), "a certificate whose issuer is merely named like Apple's intermediate is refused")
		let noIntermediate = sign(makeApp(), parts, intermediates: []) ?? ""
		check(noIntermediate.contains("not issued by a supported Apple"), "an unknown issuer is refused before signing")
		let expired = sign(makeApp(widget: false), ["": (profile(bundle: appID, certificates: [data("expired.der")]), entitlements(appID))],
						   certificate: data("expired.der"), key: data("expired.key")) ?? ""
		check(expired.contains("expired"), "an expired certificate is refused")
		let noEKU = sign(makeApp(widget: false), ["": (profile(bundle: appID, certificates: [data("noeku.der")]), entitlements(appID))],
						 certificate: data("noeku.der"), key: data("noeku.key")) ?? ""
		check(noEKU.contains("code signing"), "a certificate not for code signing is refused")
		check(sign(makeApp(), parts, key: data("other.key"))?.contains("not for this key") == true, "a key that is not the certificate's is refused")
		check(sign(makeApp(), parts, certificate: nil) == nil, "with a key only, the profile's certificate for it is used")
		check(sign(makeApp(), parts, key: Data("not a key".utf8))?.contains("cannot be read") == true, "unreadable key data is refused")
		func chain(_ name: String, _ intermediates: [Data], _ text: String, _ label: String) {
			let app = makeApp(widget: false), before = snapshot(app)
			let error = sign(app, ["": (profile(bundle: appID, certificates: [data("\(name).der")]), entitlements(appID))],
							 certificate: data("\(name).der"), key: data("\(name).key"), intermediates: intermediates) ?? ""
			check(error.contains(text) && snapshot(app) == before, label + " (nothing is changed)")
		}
		chain("notca", [intermediate, data("good.der")], "not issued by a supported Apple", "a certificate issued by a non-authority certificate is refused")
		chain("underold", [data("oldca.der")], "issuer is not valid now", "a certificate under an expired intermediate is refused")
		chain("selfsigned", [data("selfsigned.der")], "not issued by a supported Apple", "a self-signed certificate offered as its own issuer is refused")
	}

	static func componentChecks() {
		func refused(_ parts: Components, _ text: String, _ label: String, app: URL = makeApp()) {
			let before = snapshot(app)
			let error = sign(app, parts) ?? ""
			check(error.contains(text) && snapshot(app) == before, label + " (nothing is changed)")
		}
		var parts = makeParts()
		parts["PlugIns/Widget.appex"] = (profile(bundle: "\(appID).other"), entitlements("\(appID).widget"))
		refused(parts, "another App ID", "an extension profile for another App ID is refused")
		parts["PlugIns/Widget.appex"] = (profile(bundle: "\(appID).widget", team: "OTHERTEAM1"), entitlements("\(appID).widget"))
		refused(parts, "another team", "an extension profile for another team is refused")
		parts["PlugIns/Widget.appex"] = (profile(bundle: "\(appID).widget", certificates: [data("other.der")]), entitlements("\(appID).widget"))
		refused(parts, "does not include the signing certificate", "an extension profile without the signing certificate is refused")
		parts["PlugIns/Widget.appex"] = (profile(bundle: "\(appID).widget", expires: Date(timeIntervalSinceNow: -60)), entitlements("\(appID).widget"))
		refused(parts, "expired", "an expired extension profile is refused")
		parts["PlugIns/Widget.appex"] = (profile(bundle: "\(appID).widget"), entitlements("\(appID).widget", ["aps-environment": "development"]))
		refused(parts, "does not allow aps-environment", "an entitlement the profile does not allow is refused")
		parts["PlugIns/Widget.appex"] = (profile(bundle: "\(appID).widget"), entitlements(appID))
		refused(parts, "entitlements are for another App ID", "extension entitlements for the app's App ID are refused")
		parts = makeParts()
		parts[""] = (profile(bundle: appID), entitlements(appID, ["com.apple.developer.team-identifier": "OTHERTEAM1"]))
		refused(parts, "the entitlements are for another team", "entitlements naming another team are refused")
		parts = makeParts(widget: false)
		refused(parts, "no provisioning profile for this extension", "an extension without a profile is refused")
		refused(makeParts(), "must start with the app's", "an extension whose ID does not extend the app's is refused",
				app: makeApp(widgetID: "com.example.unrelated.widget"))
		parts = makeParts()
		parts["PlugIns/Missing.appex"] = parts["PlugIns/Widget.appex"]
		refused(parts, "not an extension in this app", "a profile for an extension that is not there is refused")
	}

	/// Entitlement values, checked against the profile's as iOS checks them.
	static func entitlementValues() {
		func signs(_ parts: Components, _ label: String) {
			let app = makeApp(widget: parts["PlugIns/Widget.appex"] != nil)
			check(sign(app, parts) == nil && Zsign.verifyComponents(appPath: app.path, certificate: data("good.der"), components: parts) == nil, label)
		}
		func refused(_ parts: Components, _ text: String, _ label: String) {
			let app = makeApp(widget: parts["PlugIns/Widget.appex"] != nil), before = snapshot(app)
			let error = sign(app, parts) ?? ""
			check(error.contains(text) && snapshot(app) == before, label + " (nothing is changed)")
		}
		func main(_ allowed: [String: Any], _ used: [String: Any]) -> Components {
			["": (profile(bundle: appID, entitlements: allowed), entitlements(appID, used))]
		}
		let group = "group.\(appID)"
		signs(main(["com.apple.security.application-groups": [group]], ["com.apple.security.application-groups": [group]]),
			  "an app group the profile lists is allowed")
		refused(main(["com.apple.security.application-groups": [group]], ["com.apple.security.application-groups": [group, "group.com.example.other"]]),
				"value of com.apple.security.application-groups", "an app group the profile does not list is refused")
		refused(main(["com.apple.security.application-groups": "*"], ["com.apple.security.application-groups": ["\(appID).shared"]]),
				"must start with \"group.\"", "an app group not named group.* is refused")
		refused(main([:], ["keychain-access-groups": ["OTHERTEAM1.\(appID)"]]),
				"value of keychain-access-groups", "a keychain group of another team is refused (profile allows TEAM.*)")
		refused(main(["keychain-access-groups": "*"], ["keychain-access-groups": ["OTHERTEAM1.\(appID)"]]),
				"belongs to another team", "a keychain group of another team is refused even when the profile allows any")
		signs(main([:], ["keychain-access-groups": ["\(team).\(appID)", "\(team).com.example.shared"]]), "keychain groups within the team are allowed")
		// Apple's profiles list com.apple.token next to TEAM.* (found with a real AppTesters profile).
		signs(main(["keychain-access-groups": ["\(team).*", "com.apple.token"]], ["keychain-access-groups": ["\(team).*", "com.apple.token"]]),
			  "com.apple.token is allowed when the profile lists it")
		refused(main([:], ["keychain-access-groups": ["\(team).\(appID)", "com.apple.token"]]),
				"value of keychain-access-groups", "com.apple.token is refused when the profile does not list it")
		refused(main(["keychain-access-groups": "*"], ["keychain-access-groups": ["com.apple.token2"]]),
				"belongs to another team", "only the exact com.apple.token is exempt")
		refused(main(["get-task-allow": false], ["get-task-allow": true]), "value of get-task-allow", "get-task-allow cannot be true when the profile's is false")
		signs(main([:], ["get-task-allow": false]), "get-task-allow may be false when the profile's is true")
		refused(main(["aps-environment": "development"], ["aps-environment": "production"]), "value of aps-environment", "a push environment other than the profile's is refused")
		signs(main(["com.apple.developer.associated-domains": "*"], ["com.apple.developer.associated-domains": ["applinks:example.com"]]),
			  "associated domains are allowed by a profile value of *")
		refused(main(["com.apple.developer.icloud-container-identifiers": ["iCloud.\(appID)"]], ["com.apple.developer.icloud-container-identifiers": ["iCloud.com.example.other"]]),
				"value of com.apple.developer.icloud-container-identifiers", "an iCloud container the profile does not list is refused")
		refused(main(["com.example.dictionary": ["a": 1]], ["com.example.dictionary": ["a": 1]]),
				"value of com.example.dictionary", "an entitlement value that is not a string, boolean or list of strings is refused")
		refused(main(["com.apple.security.application-groups": [group]], ["com.apple.security.application-groups": [group, 7]]),
				"value of com.apple.security.application-groups", "a list containing a non-string is refused")
		signs(["": (profile(bundle: appID, edit: { body in
			var e = body["Entitlements"] as! [String: Any]; e["application-identifier"] = "\(team).*"; body["Entitlements"] = e
		}), entitlements(appID))], "a wildcard profile signs a specific App ID")
		refused(["": (profile(bundle: appID, entitlements: ["com.apple.developer.team-identifier": "OTHERTEAM1"]), entitlements(appID))],
				"profile's entitlements are for another team", "a profile whose entitlements name another team is refused")

		// Each extension is checked against its own profile, not the app's.
		var parts = makeParts()
		parts[""] = (profile(bundle: appID, entitlements: ["com.apple.security.application-groups": [group]]), entitlements(appID, ["com.apple.security.application-groups": [group]]))
		parts["PlugIns/Widget.appex"] = (profile(bundle: "\(appID).widget"), entitlements("\(appID).widget", ["com.apple.security.application-groups": [group]]))
		refused(parts, "PlugIns/Widget.appex: the provisioning profile does not allow com.apple.security.application-groups",
				"an extension's app group must be in the extension's own profile")
		parts["PlugIns/Widget.appex"] = (profile(bundle: "\(appID).widget", entitlements: ["com.apple.security.application-groups": [group]]),
										 entitlements("\(appID).widget", ["com.apple.security.application-groups": [group]]))
		signs(parts, "an app and its extension sharing an app group, each allowed by its own profile")
		check(entitlementsBlob(makeSigned(parts).appendingPathComponent("PlugIns/Widget.appex/Widget"))["com.apple.security.application-groups"] as? [String] == [group],
			  "the extension is signed with its own app group")
	}

	static func makeSigned(_ parts: Components) -> URL {
		let app = makeApp()
		precondition(sign(app, parts) == nil)
		return app
	}

	static func structure() {
		for (path, text) in [("Watch/Zag Watch.app", "Apple Watch apps are not supported"), ("AppClips/Clip.app", "App Clips are not supported"),
							 ("XPCServices/Helper.xpc", "XPC services are not supported"), ("PlugIns/Widget.appex/PlugIns/Inner.appex", "inside other bundles"),
							 ("Nested.app", "nested apps are not supported")] {
			let app = makeApp(extra: [path]), before = snapshot(app)
			let error = sign(app, makeParts()) ?? ""
			check(error.contains(text) && snapshot(app) == before, "\(path): \(text) (nothing is changed)")
		}
	}

	static func malformed() {
		let broken = makeApp()
		try! Data("not a Mach-O".utf8).write(to: broken.appendingPathComponent("Frameworks/libzag.dylib"))
		check(sign(broken, makeParts())?.contains("Signing failed") == true, "a library that cannot be signed fails the whole app")
		let badExe = makeApp()
		try! Data("not a Mach-O".utf8).write(to: badExe.appendingPathComponent("PlugIns/Widget.appex/Widget"))
		check(sign(badExe, makeParts())?.contains("Signing failed") == true, "an extension executable that cannot be signed fails the app")
		check(sign(makeApp(widget: false), ["": (Data("garbage".utf8), entitlements(appID))])?.contains("cannot be read") == true, "an unreadable profile is refused")
		check(sign(makeApp(widget: false), ["": (profile(bundle: appID), Data())])?.contains("No entitlements") == true, "missing entitlements are refused")
		check(sign(work.appendingPathComponent("missing.app"), makeParts())?.contains("Not an app") == true, "a missing app is refused")

		// Malformed profiles.
		func badProfile(_ provision: Data, _ text: String, _ label: String) {
			let app = makeApp(widget: false), before = snapshot(app)
			let error = sign(app, ["": (provision, entitlements(appID))]) ?? ""
			check(error.contains(text) && snapshot(app) == before, label + " (nothing is changed)")
		}
		let good = profile(bundle: appID)
		badProfile(good.prefix(good.count / 2), "cannot be read", "a truncated profile is refused")
		badProfile(cmsSigned(Data("not a property list".utf8)), "cannot be read", "a signed profile that is not a property list is refused")
		badProfile(cmsSigned(plist(["an", "array"])), "cannot be read", "a profile that is not a dictionary is refused")
		badProfile(profile(bundle: appID, edit: { $0["TeamIdentifier"] = [] }), "has no team", "a profile without a team is refused")
		badProfile(profile(bundle: appID, edit: { $0["Entitlements"] = nil }), "incomplete", "a profile without entitlements is refused")
		badProfile(profile(bundle: appID, edit: { $0["ExpirationDate"] = nil }), "incomplete", "a profile without an expiry date is refused")
		badProfile(profile(bundle: appID, edit: { $0["DeveloperCertificates"] = [] }), "does not include the signing certificate", "a profile without certificates is refused")
		badProfile(profile(bundle: appID, edit: { $0["DeveloperCertificates"] = [Data("junk".utf8)] }), "does not include the signing certificate", "a profile with an unreadable certificate is refused")

		// Partial failures: whatever was signed before the failure, the
		// result is reported as failed and does not verify afterwards.
		let partial = makeApp(), parts = makeParts()
		try! Data("not a Mach-O".utf8).write(to: partial.appendingPathComponent("Zag"))
		check(sign(partial, parts)?.contains("Signing failed") == true
			  && Zsign.verifyComponents(appPath: partial.path, certificate: data("good.der"), components: parts) != nil,
			  "a main executable that cannot be signed fails, after the extension was signed, and the result does not verify")
		check(Zsign.verifyComponents(appPath: broken.path, certificate: data("good.der"), components: makeParts()) != nil,
			  "an app whose library failed to sign does not verify")

		// The original entry point no longer reports success for a certificate
		// it cannot make a signature with (it used to print "Signed OK!").
		let legacy = makeApp(widget: false)
		let profileFile = work.appendingPathComponent("legacy.mobileprovision"), keyFile = pki.appendingPathComponent("fake.key")
		try! profile(bundle: appID, certificates: [data("fake.der")]).write(to: profileFile)
		var reported: Bool?
		let legacyBefore = snapshot(legacy)
		let result = Zsign.sign(appPath: legacy.path, provisionPath: profileFile.path, p12Path: keyFile.path, removeProvision: true) { ok, _ in reported = ok }
		check(!result && reported != true, "the original entry point fails instead of reporting an unsigned app as signed")
		check(snapshot(legacy) == legacyBefore,
			  "the original entry point stops before changing the app")

		// The original entry point still reads PKCS #12 files (modern and
		// legacy RC2 encryption, as many exported certificates use); a test
		// identity then stops at the chain check, which a real Apple
		// certificate passes (scripts/test-zag-zsign-branch.sh).
		for name in ["good.p12", "good.legacy.p12"] {
			var message = ""
			let app = makeApp(widget: false), provision = work.appendingPathComponent("\(name).mobileprovision")
			try! profile(bundle: appID).write(to: provision)
			_ = Zsign.sign(appPath: app.path, provisionPath: provision.path, p12Path: pki.appendingPathComponent(name).path, p12Password: "zagtest") { _, error in
				message = error?.localizedDescription ?? ""
			}
			check(message.contains("not issued by a supported Apple"), "\(name): the certificate is read, then refused by the chain check, with a clear error")
		}

		// Certificate import's revocation check (checkCert) answers as it did
		// before this branch: the chain check no longer fails its loading.
		func revocation(_ password: String) -> (Int32, String) {
			let done = DispatchSemaphore(value: 0)
			var result: (Int32, String) = (-1, "")
			let provision = work.appendingPathComponent("revocation.mobileprovision")
			try! profile(bundle: appID).write(to: provision)
			Zsign.checkRevokage(provisionPath: provision.path, p12Path: pki.appendingPathComponent("good.p12").path, p12Password: password) { status, _, error in
				result = (status, error ?? ""); done.signal()
			}
			done.wait()
			return result
		}
		let unknownIssuer = revocation("zagtest"), wrongPassword = revocation("wrong")
		check(unknownIssuer.0 == 2 && unknownIssuer.1.contains("Unable to determine issuer"), "certificate import: a non-Apple certificate gets the same answer as before")
		check(wrongPassword.0 == 2 && wrongPassword.1.contains("check your password"), "certificate import: a wrong password gets the same answer as before")
	}

	/// Archives accepted by import inspection are read by the signer, which
	/// uses the same certificate; refused ones are refused for a stated reason.
	static func pkcs12Policy() {
		let unicode = "P\u{e4}ss-\u{5bc6}"
		for (name, password) in [("good.p12", "zagtest"), ("good.legacy.p12", "zagtest"), ("good.pbmac1.p12", "zagtest"),
								 ("good.empty.p12", ""), ("good.unicode.p12", unicode), ("good.chain.p12", "zagtest"),
								 ("good.newline.p12", "zagtest")] {
			let inspection = Zsign.inspectPKCS12(data(name), password: password)
			check(inspection.certificate == data("good.der") && inspection.failure == nil,
				  "\(name): import inspection accepts the archive and finds its signing certificate")
			var message = ""
			let app = makeApp(widget: false), provision = work.appendingPathComponent("policy-\(name).mobileprovision")
			try! profile(bundle: appID).write(to: provision)
			_ = Zsign.sign(appPath: app.path, provisionPath: provision.path, p12Path: pki.appendingPathComponent(name).path, p12Password: password) { _, error in
				message = error?.localizedDescription ?? ""
			}
			check(message.contains("not issued by a supported Apple"), "\(name): the signer reads the same identity (stopped only by the chain check)")
		}
		check(Zsign.inspectPKCS12(data("good.p12"), password: "zagtest ").failure == "integrity-failed",
			  "a password is used exactly as typed (a trailing space is a different password)")
		check(Zsign.inspectPKCS12(data("good.nomac.p12"), password: "zagtest").failure == "no-integrity",
			  "an archive without integrity protection is refused")
		check(Zsign.inspectPKCS12(data("good.unicode.p12"), password: "Pa\u{308}ss-\u{5bc6}").failure == "integrity-failed",
			  "a password is not Unicode-normalised")
		check(!Zsign.inspectPKCS12(data("good.p12"), password: "zagtest").family.isEmpty,
			  "inspection reports an algorithm summary")
	}
}
