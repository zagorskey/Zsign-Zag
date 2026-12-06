import Foundation
import ZagOCSPTesting

// Certificate status (checkCert) tests, run by ocsp-status-tests.sh. The
// identities are issued by a test intermediate with Apple WWDR G3's name
// under a test anchor, which this test build trusts in place of Apple's
// (ZagOCSPTestUsePEM), and carry an OCSP URL on ocsp.zag.test, which
// MockOCSP answers in-process with responses made by openssl ocsp. Nothing
// leaves this process.

let pki = URL(fileURLWithPath: ProcessInfo.processInfo.environment["ZAG_PKI"]!)
func data(_ name: String) -> Data { try! Data(contentsOf: pki.appendingPathComponent(name)) }

nonisolated(unsafe) var failures = 0
func check(_ condition: Bool, _ label: String) {
	if condition { print("PASS: \(label)") } else { print("FAIL: \(label)"); failures += 1 }
}

enum Reply {
	case body(Int, Data)
	case fail(URLError.Code)
	case partial(Data, URLError.Code)
}

final class MockOCSP: URLProtocol {
	private static let lock = NSLock()
	nonisolated(unsafe) private static var replies: [String: Reply] = [:]
	nonisolated(unsafe) private static var badRequests = 0
	nonisolated(unsafe) private static var counts: [String: Int] = [:]

	static func set(_ path: String, _ reply: Reply) { lock.withLock { replies[path] = reply } }
	static var unexpectedRequests: Int { lock.withLock { badRequests } }
	static func requests(_ path: String) -> Int { lock.withLock { counts[path, default: 0] } }

	override class func canInit(with request: URLRequest) -> Bool { request.url?.host == "ocsp.zag.test" }
	override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

	override func startLoading() {
		let url = request.url!
		let reply = Self.lock.withLock { () -> Reply? in
			// checkCert must send an OCSP request, not anything else.
			if request.httpMethod != "POST" || request.value(forHTTPHeaderField: "Content-Type") != "application/ocsp-request" {
				Self.badRequests += 1
			}
			Self.counts[url.path, default: 0] += 1
			return Self.replies[url.path]
		}
		guard let reply else { client?.urlProtocol(self, didFailWithError: URLError(.unsupportedURL)); return }
		func respond(_ status: Int) {
			let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1",
										   headerFields: ["Content-Type": "application/ocsp-response"])!
			client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
		}
		switch reply {
		case let .body(status, body):
			respond(status)
			client?.urlProtocol(self, didLoad: body)
			client?.urlProtocolDidFinishLoading(self)
		case let .fail(code):
			client?.urlProtocol(self, didFailWithError: URLError(code))
		case let .partial(body, code):
			respond(200)
			client?.urlProtocol(self, didLoad: body)
			client?.urlProtocol(self, didFailWithError: URLError(code))
		}
	}

	override func stopLoading() {}
}

struct Result { var status: Int32; var expiry: Date?; var error: String? }

func status(_ identity: String) -> Result? {
	let done = DispatchSemaphore(value: 0)
	let lock = NSLock()
	var result: Result?
	Zsign.checkRevokage(provisionPath: pki.appendingPathComponent("\(identity).mobileprovision").path,
						p12Path: pki.appendingPathComponent("\(identity).p12").path,
						p12Password: "zagtest") { status, expiry, error in
		lock.withLock { result = Result(status: status, expiry: expiry, error: error) }
		done.signal()
	}
	guard done.wait(timeout: .now() + 30) == .success else { return nil }
	return lock.withLock { result }
}

/// Every failure must answer 2 (status unknown), never 0 (good) or 1.
func unknown(_ label: String, _ reply: Reply) {
	MockOCSP.set("/probe", reply)
	let result = status("probe")
	check(result?.status == 2, "\(label): status unknown, not good (\(result.map { "\($0.status)" } ?? "no answer"))")
}

@main struct ZagOCSPStatusTests {
	static func main() {
		setvbuf(stdout, nil, _IOLBF, 0)  // results survive a crash
		URLProtocol.registerClass(MockOCSP.self)

		// Under Apple's own anchors nothing synthetic is trusted: the
		// certificate is refused before any request is sent.
		MockOCSP.set("/valid", .body(200, data("resp-valid.der")))
		let untrusted = status("valid")
		check(untrusted?.status == 2 && untrusted?.error != nil && MockOCSP.requests("/valid") == 0,
			  "a certificate not issued by Apple's intermediate: status unknown, with no request sent")
		guard ZagOCSPTestUsePEM(pki.appendingPathComponent("issuer.pem").path, pki.appendingPathComponent("root.pem").path) == 0 else {
			print("FAIL: the test anchor could not be loaded"); exit(1)
		}
		let good = data("resp-valid.der"), expiredGood = data("resp-expired.der")
		MockOCSP.set("/valid", .body(200, good))
		MockOCSP.set("/expired", .body(200, expiredGood))
		MockOCSP.set("/revoked", .body(200, data("resp-revoked.der")))
		MockOCSP.set("/unknown", .body(200, data("resp-unknown.der")))
		let now = Date()

		// Certificate cases, each with the responder's real answer.
		let valid = status("valid")
		check(valid?.status == 0 && (valid?.expiry ?? .distantPast) > now && valid?.error == nil,
			  "valid certificate: good, with its future expiry")
		let expired = status("expired")
		check(expired?.status == 0 && (expired?.expiry ?? .distantFuture) < now,
			  "expired certificate: the responder's good status, with the past expiry reported for the caller to refuse")
		let revoked = status("revoked")
		check(revoked?.status == 1 && revoked?.expiry != nil, "revoked certificate: revoked")
		check(status("unknown")?.status == 2, "certificate the responder does not know: status unknown")

		// A certificate that only borrows the intermediate's name.
		MockOCSP.set("/forged", .body(200, good))
		let forged = status("forged")
		check(forged?.status == 2 && forged?.error != nil && MockOCSP.requests("/forged") == 0,
			  "certificate from an impostor with the intermediate's name: status unknown, with no request sent")

		// Forged and unauthorised answers, including good answers for the
		// revoked certificate: none may be believed.
		for (response, label) in [("revoked-forged", "a good answer for the revoked certificate from a self-signed responder"),
								  ("revoked-forged-impostor", "a good answer for the revoked certificate signed by the impostor")] {
			MockOCSP.set("/revoked", .body(200, data("resp-\(response).der")))
			let result = status("revoked")
			check(result?.status == 2, "\(label): status unknown, not good (\(result.map { "\($0.status)" } ?? "no answer"))")
		}
		MockOCSP.set("/revoked", .body(200, data("resp-revoked.der")))
		for (response, label) in [("valid-noeku", "responder without OCSP Signing"), ("valid-otherca", "responder of another intermediate"),
								  ("valid-selfsigned", "self-signed responder"), ("valid-expiredresponder", "expired responder"),
								  ("valid-nocerts", "responder certificate missing"), ("valid-impostor", "impostor signature"),
								  ("valid-nonext", "no nextUpdate"), ("duplicate", "two answers for one certificate")] {
			unknown(label, .body(200, data("resp-\(response).der")))
		}
		MockOCSP.set("/probe", .body(200, data("resp-valid-direct.der")))
		check(status("probe")?.status == 2, "the intermediate's own good answer about another certificate: status unknown")
		MockOCSP.set("/valid", .body(200, data("resp-valid-direct.der")))
		check(status("valid")?.status == 0, "a good answer signed by the intermediate itself: good")
		MockOCSP.set("/valid", .body(200, good))

		// Answers that are not about this certificate or not usable.
		unknown("a good answer about another certificate", .body(200, good))
		unknown("empty body", .body(200, Data()))
		unknown("non-DER body", .body(200, Data("<html>gateway error</html>".utf8)))
		var random = SystemRandomNumberGenerator()
		unknown("1 KiB of random bytes", .body(200, Data((0..<1024).map { _ in UInt8.random(in: 0...255, using: &random) })))
		unknown("empty SEQUENCE", .body(200, Data([0x30, 0x00])))
		unknown("successful status without response bytes", .body(200, Data([0x30, 0x03, 0x0A, 0x01, 0x00])))
		for (code, name) in [(1, "malformedRequest"), (2, "internalError"), (3, "tryLater"), (5, "sigRequired"), (6, "unauthorized")] {
			unknown("OCSP \(name)", .body(200, Data([0x30, 0x03, 0x0A, 0x01, UInt8(code)])))
		}
		unknown("HTTP 500 with a good answer", .body(500, good))
		unknown("HTTP 404", .body(404, Data()))

		// Unavailable and interrupted responders.
		for code in [URLError.Code.cannotConnectToHost, .notConnectedToInternet, .timedOut, .cannotFindHost] {
			MockOCSP.set("/probe", .fail(code))
			let result = status("probe")
			check(result?.status == 2 && result?.error != nil, "responder unavailable (\(code.rawValue)): status unknown, with the error")
		}
		MockOCSP.set("/probe", .partial(good.prefix(good.count / 2), .networkConnectionLost))
		let cut = status("probe")
		check(cut?.status == 2 && cut?.error != nil, "connection lost halfway through the answer: status unknown, with the error")

		// Every truncation of a good answer.
		var truncations = 0
		for length in 1..<good.count {
			MockOCSP.set("/probe", .body(200, good.prefix(length)))
			if status("probe")?.status == 2 { truncations += 1 }
		}
		check(truncations == good.count - 1, "all \(good.count - 1) truncations of a good answer: status unknown (\(truncations))")

		// Corrupted answers: none may change the answer. Each is unknown, or
		// (when only unsigned bytes such as the outer signature algorithm's
		// parameters changed; ocsp-verify-check proves the signed data is
		// then intact) gives exactly the signed status.
		for (identity, answer, signed) in [("valid", good, Int32(0)), ("revoked", data("resp-revoked.der"), Int32(1))] {
			var changed = 0, unknownCount = 0, other = 0
			for _ in 0..<1000 {
				var bytes = [UInt8](answer)
				for _ in 0..<Int.random(in: 1...4, using: &random) {
					bytes[Int.random(in: 0..<bytes.count, using: &random)] = UInt8.random(in: 0...255, using: &random)
				}
				guard Data(bytes) != answer else { continue }
				changed += 1
				MockOCSP.set("/\(identity)", .body(200, Data(bytes)))
				switch status(identity)?.status {
				case 2: unknownCount += 1
				case signed: break
				default: other += 1
				}
			}
			MockOCSP.set("/\(identity)", .body(200, answer))
			check(changed > 900 && other == 0 && unknownCount * 100 >= changed * 99,
				  "\(changed) randomly corrupted \(identity) answers: \(unknownCount) unknown, the rest the signed status, none different (\(other))")
		}

		// Repetition: the original defect failed about one check in eight.
		var repeated = 0
		for _ in 0..<500 where status("valid")?.status == 0 { repeated += 1 }
		check(repeated == 500, "500 consecutive checks of the valid certificate: all good")

		// Concurrent checks of different certificates.
		let identities: [(String, Int32)] = [("valid", 0), ("expired", 0), ("revoked", 1), ("unknown", 2)]
		let lock = NSLock()
		var right = 0
		DispatchQueue.concurrentPerform(iterations: 400) { index in
			let (identity, expected) = identities[index % identities.count]
			if status(identity)?.status == expected { lock.withLock { right += 1 } }
		}
		check(right == 400, "400 concurrent checks across four certificates: each answered for its own certificate (\(right))")

		check(MockOCSP.unexpectedRequests == 0, "every request was an OCSP POST")
		if failures > 0 { print("FAIL: \(failures) certificate status test(s) failed"); exit(1) }
		print("SUCCESS: certificate status tests passed")
	}
}
