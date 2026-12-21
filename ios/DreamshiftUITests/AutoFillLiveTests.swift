import CryptoKit
import XCTest

/// The live AutoFill test (docs/passwords.md "On the phone", .claude/rules/ios-autofill.md): the real app and its
/// AutoFill extension (ios/DreamshiftAutoFill) in Safari, against a real Dreamshift test instance with a free vault of
/// two Google-like logins (alice@example.com with a one-time code, bob.work@example.com without). Run only by
/// scripts/ios-autofill-live.sh (CI: ios.yml with `-f shots=autofill-live`), which starts the server, the sign-in pages
/// on https://accounts.example.com and a control port (`HELPER`) that sends Face ID matches into the simulator and
/// reports what the pages and the server got.
///
/// The steps: pair the app (the debug build's -demoPair link), set up this phone's key in Settings › Passwords and keys
/// with Face ID, turn Dreamshift on in iOS Settings › General › AutoFill & Passwords, then in Safari: the email page
/// (the keyboard bar names the account; the list shows both emails; the fill asks Face ID), the password page and the
/// code page (the same login on the same site within 90 s: no Face ID; the code list has only logins with a code),
/// then the app's AutoFill switches, which must reach the server. Each step leaves a screenshot; every check is
/// printed as an `AFLIVE` line and kept in `checks.txt`.
///
/// A simulator has no Secure Enclave on CI runners: the app is started with `-simEnclave 1`, which only then keeps this
/// phone's keys in software (DeviceKey.swift, Debug simulator builds only). The test notes which way it ran.
final class AutoFillLiveTests: XCTestCase {
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
    private let safari = XCUIApplication(bundleIdentifier: "com.apple.mobilesafari")
    private let prefs = XCUIApplication(bundleIdentifier: "com.apple.Preferences")
    private var helper = ""
    private var checks: [(name: String, ok: Bool, detail: String)] = []
    private var shotNo = 0

    private let alice = "alice@example.com"
    private let bob = "bob.work@example.com"
    private let alicePassword = "Alice-pass-4821!"
    private let site = "https://accounts.example.com/signin"

    override func setUpWithError() throws {
        // Every step runs and reports, so one run shows all that works and all that does not.
        continueAfterFailure = true
    }

    // MARK: The test

    func testLiveAutoFillInSafari() throws {
        let env = ProcessInfo.processInfo.environment
        guard let pair = env["PAIR"], !pair.isEmpty, let h = env["HELPER"], !h.isEmpty else {
            throw XCTSkip("Run by scripts/ios-autofill-live.sh (TEST_RUNNER_PAIR, TEST_RUNNER_HELPER).")
        }
        helper = h
        let seed = (env["SEED"].flatMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any] }) ?? [:]
        let items = seed["items"] as? [[String: Any]] ?? []
        let aliceId = items.first { $0["username"] as? String == alice }?["id"] as? String ?? ""
        let vault = seed["vault"] as? String ?? "personal"
        let started = Date().timeIntervalSince1970 * 1000
        defer { report() }

        // 0. Where this phone's keys live.
        var seNote = "SecureEnclave.isAvailable = \(SecureEnclave.isAvailable)"
        do { _ = try SecureEnclave.P256.KeyAgreement.PrivateKey() } catch { seNote += "; making a Secure Enclave key: \(error)" }
        note("secure-enclave", seNote)

        // 1. The app, paired with the test server: Settings › Passwords and keys, this phone's Set up (Face ID).
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US", "-demoPair", pair, "-simEnclave", "1", "-demoSettings", "1", "-demoPage", "passwords"]
        app.launch()
        let vaultRow = app.staticTexts["Personal"].firstMatch
        check("app shows the seeded vault", vaultRow.waitForExistence(timeout: 40))
        shot("01-app-passwords")
        let setUp = app.buttons["Set up"].firstMatch
        if reveal(setUp, in: app) {
            setUp.tap()
            let done = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "This phone is set up")).firstMatch
            let ok = faceID(until: { done.exists }, apps: [app])
            shot("02-app-phone-set-up")
            check("this phone's key is set up with Face ID", ok, ok ? "" : errorText(app))
            check("the phone's row stops offering Set up after it", waitGone(app.buttons["Set up"].firstMatch, 15))
        } else {
            check("this phone's Set up button is there", false, errorText(app))
        }

        // 2. iOS Settings › General › AutoFill & Passwords › Dreamshift on (iOS 17: Passwords › Password Options).
        prefs.terminate()
        prefs.launch()
        var opened = tapLabel("General", in: prefs) && tapLabel("AutoFill & Passwords", in: prefs)
        if !opened { prefs.terminate(); prefs.launch(); opened = tapLabel("Passwords", in: prefs) && tapLabel("Password Options", in: prefs) }
        shot("03-settings-autofill")
        let provider = prefs.switches["Dreamshift"].firstMatch
        if reveal(provider, in: prefs) {
            if (provider.value as? String) != "1" { toggle(provider) }
            allowAlerts([prefs])
            // Dreamshift's configuration sheet (ShowsConfigurationUI): its Done.
            let doneButton = prefs.buttons["Done"].firstMatch
            if doneButton.waitForExistence(timeout: 8) { shot("04-settings-config-sheet"); doneButton.tap() }
            check("Dreamshift is on as the AutoFill provider in iOS Settings", waitValue(provider, "1", 10), "value \(provider.value ?? "nil")")
        } else {
            check("Dreamshift is listed in iOS Settings › AutoFill & Passwords", false, "opened: \(opened)\n\(prefs.debugDescription.prefix(4000))")
        }
        shot("05-settings-provider-on")

        // Back in the app: it hands the logins to iOS (FillOtherApps refresh → publishFromPage).
        app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        Thread.sleep(forTimeInterval: 3)
        shot("06-app-fill-other-apps")

        // 3. Safari: the email page.
        get("/reset")
        XCUIDevice.shared.system.open(URL(string: site)!)
        check("Safari opens", safari.wait(for: .runningForeground, timeout: 20))
        dismissSafariIntro()
        let email = safari.webViews.textFields["Email or phone"].firstMatch
        check("the email page loads", email.waitForExistence(timeout: 30), safari.webViews.firstMatch.debugDescription.prefix(2000).description)
        focus(email)
        shot("07-email-keyboard-bar")
        attachTree("keyboard-email")
        let barAlice = suggestion(containing: alice)
        check("the keyboard bar names the account (alice@example.com)", barAlice.waitForExistence(timeout: 10))

        // The list (key › Dreamshift): both accounts by email.
        if openList() {
            shot("08-list-password-mode")
            let rowAlice = anyText(alice), rowBob = anyText(bob)
            check("the list shows both emails", rowAlice.waitForExistence(timeout: 10) && rowBob.exists, "alice \(rowAlice.exists), bob \(rowBob.exists)")
            closeList()
        } else {
            check("the keyboard bar's key opens Dreamshift's list", false, keyboardTree())
        }

        // Fill from the bar: needs Face ID once.
        focus(email)
        let barAgain = suggestion(containing: alice)
        if barAgain.waitForExistence(timeout: 10) {
            let before = count()
            barAgain.tap()
            Thread.sleep(forTimeInterval: 3)
            shot("09-email-face-id-asked")
            check("the first fill waits for Face ID", (email.value as? String) != alice, "value \(email.value ?? "nil")")
            let filled = faceID(until: { (email.value as? String) == alice }, apps: [safari])
            check("the first fill fills the email after Face ID", filled, "value \(email.value ?? "nil")")
            check("the first fill took a Face ID match", count() > before)
            shot("10-email-filled")
        } else {
            check("the keyboard bar offers alice again", false, keyboardTree())
        }
        tapNext()

        // 4. The password page: the same login on the same site within 90 s, no Face ID.
        let password = safari.webViews.secureTextFields["Enter your password"].firstMatch
        check("the password page loads", password.waitForExistence(timeout: 20))
        focus(password)
        shot("11-password-keyboard-bar")
        attachTree("keyboard-password")
        let barPw = suggestion(containing: alice)
        check("the keyboard bar names the account on the password page", barPw.waitForExistence(timeout: 10))
        if barPw.exists {
            let before = count()
            barPw.tap()
            let filled = waitUntil(10) { !((password.value as? String) ?? "").isEmpty && (password.value as? String) != "Enter your password" }
            shot("12-password-filled-no-face-id")
            check("the second fill (password) needs no Face ID within 90 s", filled && count() == before, "filled \(filled), matches \(before) → \(count())")
        }
        tapNext()
        let afterPw = get("/state")["posted"] as? [[String: Any]] ?? []
        let pwStep = afterPw.last { $0["step"] as? String == "password" }
        check("the page got alice's password", pwStep?["password"] as? String == alicePassword && pwStep?["identifier"] as? String == alice, "identifier \(pwStep?["identifier"] ?? "nil")")

        // 5. The code page: the live code of the same login, no Face ID.
        let code = safari.webViews.textFields["Enter code"].firstMatch
        check("the code page loads", code.waitForExistence(timeout: 20))
        focus(code)
        shot("13-code-keyboard-bar")
        attachTree("keyboard-code")
        let barCode = codeSuggestion()
        check("the keyboard bar offers a verification code from Dreamshift", barCode.exists, keyboardTree())
        if barCode.exists {
            let before = count()
            barCode.tap()
            let codes = get("/totp")
            let want = [codes["now"], codes["prev"], codes["next"]].compactMap { $0 as? String }
            let filled = waitUntil(10) { want.contains((code.value as? String) ?? "") }
            shot("14-code-filled")
            check("the code page fills alice's live code without Face ID", filled && count() == before, "value \(code.value ?? "nil"), want \(want), matches \(before) → \(count())")
        }
        // The code list: only logins with a code (alice, not bob), with the live code.
        if openList(clearing: code) {
            shot("15-list-code-mode")
            let rowAlice = anyText(alice), rowBob = anyText(bob)
            check("the code list shows alice's email", rowAlice.waitForExistence(timeout: 10))
            check("the code list leaves out the login without a code (bob)", !rowBob.exists)
            let liveCode = anyMatching(NSPredicate(format: "label MATCHES %@", "^[0-9]{3} ?[0-9]{3}$"))
            check("the code list shows the live code of the unlocked login", liveCode.exists)
            closeList()
        } else {
            check("the code page's key opens Dreamshift's code list", false, keyboardTree())
        }

        // 6. The app: the fills reach the server (POST /api/vault/passwords/used), and the AutoFill switches.
        app.terminate()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US", "-demoPair", pair, "-simEnclave", "1", "-demoSettings", "1", "-demoPage", "passwords"]
        app.launch()
        _ = app.staticTexts["Personal"].firstMatch.waitForExistence(timeout: 30)
        let used = waitUntil(20) { [self] in
            let list = get("/items?vault=\(vault)")["items"] as? [[String: Any]] ?? []
            return ((list.first { $0["id"] as? String == aliceId }?["lastUsedAt"] as? Double) ?? 0) >= started
        }
        check("the queued fills reached the server (alice's last use)", used)

        let auto = app.switches["Sign in automatically after filling"].firstMatch
        if reveal(auto, in: app) {
            shot("16-app-autofill-switch")
            toggle(auto)
            check("Sign in automatically off reaches the server", waitUntil(10) { [self] in get("/settings")["autoSignIn"] as? Bool == false })
            shot("17-app-autofill-switch-off")
            toggle(auto)
            check("Sign in automatically on again reaches the server", waitUntil(10) { [self] in get("/settings")["autoSignIn"] as? Bool == true })
        } else {
            check("the AutoFill switch is in Settings › Passwords and keys", false)
        }
        // The item's own "Don't sign in automatically".
        if reveal(app.staticTexts["All Items"].firstMatch, in: app, up: false) {
            app.staticTexts["All Items"].firstMatch.tap()
            let row = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", alice)).firstMatch
            if row.waitForExistence(timeout: 10) {
                row.tap()
                let own = app.switches["Don't sign in automatically"].firstMatch
                if reveal(own, in: app) {
                    shot("18-item-no-auto-sign-in")
                    toggle(own)
                    check("the item's Don't sign in automatically reaches the server", waitUntil(10) { [self] in (get("/settings")["noAutoSignIn"] as? [String] ?? []).contains(aliceId) })
                    shot("19-item-no-auto-sign-in-on")
                    toggle(own)
                    check("turning it off again reaches the server", waitUntil(10) { [self] in !(get("/settings")["noAutoSignIn"] as? [String] ?? []).contains(aliceId) })
                } else {
                    check("the item shows Don't sign in automatically", false)
                }
            } else {
                check("All Items lists alice", false)
            }
        } else {
            check("All Items is there", false)
        }
    }

    // MARK: Checks and screenshots

    private func check(_ name: String, _ ok: Bool, _ detail: String = "") {
        checks.append((name, ok, detail))
        print("AFLIVE \(ok ? "PASS" : "FAIL") \(name)\(detail.isEmpty ? "" : " — \(detail.prefix(300))")")
        get("/log?m=" + ("\(ok ? "PASS" : "FAIL") \(name)".addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? ""))
        XCTAssertTrue(ok, "\(name) \(detail)")
    }

    private func note(_ name: String, _ text: String) {
        print("AFLIVE NOTE \(name): \(text)")
        let a = XCTAttachment(string: text)
        a.name = "note-\(name)"
        a.lifetime = .keepAlways
        add(a)
    }

    private func report() {
        let text = checks.map { "\($0.ok ? "PASS" : "FAIL")\t\($0.name)\($0.detail.isEmpty ? "" : "\t\($0.detail.replacingOccurrences(of: "\n", with: " ").prefix(500))")" }.joined(separator: "\n")
        let a = XCTAttachment(string: text)
        a.name = "checks"
        a.lifetime = .keepAlways
        add(a)
    }

    private func shot(_ name: String) {
        shotNo += 1
        let a = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        a.name = name
        a.lifetime = .keepAlways
        add(a)
    }

    private func attachTree(_ name: String) {
        let a = XCTAttachment(string: keyboardTree())
        a.name = "tree-\(name)"
        a.lifetime = .keepAlways
        add(a)
    }

    private func keyboardTree() -> String {
        let kb = safari.keyboards.firstMatch
        return "keyboard: \(kb.exists ? kb.debugDescription : "none")\n\nsafari: \(safari.debugDescription.prefix(12000))"
    }

    private func errorText(_ app: XCUIApplication) -> String {
        app.staticTexts.allElementsBoundByIndex.prefix(60).map(\.label).filter { !$0.isEmpty }.joined(separator: " | ")
    }

    // MARK: The control port (scripts/ios-autofill-live.mjs)

    @discardableResult
    private func get(_ path: String, timeout: TimeInterval = 20) -> [String: Any] {
        guard let url = URL(string: helper + path) else { return [:] }
        var out: [String: Any] = [:]
        let sem = DispatchSemaphore(value: 0)
        URLSession.shared.dataTask(with: url) { d, _, _ in
            if let d, let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] { out = o }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + timeout)
        return out
    }

    /// Face ID matches sent so far.
    private func count() -> Int { get("/faceid/count")["matches"] as? Int ?? -1 }

    /// Sends Face ID matches until `done` holds: the prompt comes a moment after the tap, and a match sent before it
    /// does nothing. Answers iOS's first "use Face ID?" question on the way.
    private func faceID(until done: () -> Bool, apps: [XCUIApplication], timeout: TimeInterval = 40) -> Bool {
        let end = Date().addingTimeInterval(timeout)
        while Date() < end {
            allowAlerts(apps)
            if done() { return true }
            Thread.sleep(forTimeInterval: 1.0)
            allowAlerts(apps)
            get("/faceid/match")
            Thread.sleep(forTimeInterval: 1.5)
            if done() { return true }
        }
        return done()
    }

    private func allowAlerts(_ apps: [XCUIApplication]) {
        for a in [springboard] + apps {
            let alert = a.alerts.firstMatch
            guard alert.exists else { continue }
            for label in ["OK", "Allow", "Continue"] where alert.buttons[label].exists {
                print("AFLIVE NOTE alert: \(alert.label) → \(label)")
                alert.buttons[label].tap()
                break
            }
        }
    }

    // MARK: Finding and tapping

    private func waitUntil(_ timeout: TimeInterval, _ cond: () -> Bool) -> Bool {
        let end = Date().addingTimeInterval(timeout)
        while Date() < end {
            if cond() { return true }
            Thread.sleep(forTimeInterval: 0.5)
        }
        return cond()
    }

    private func waitGone(_ e: XCUIElement, _ timeout: TimeInterval) -> Bool { waitUntil(timeout) { !e.exists } }

    private func waitValue(_ e: XCUIElement, _ value: String, _ timeout: TimeInterval) -> Bool {
        waitUntil(timeout) { (e.value as? String) == value }
    }

    /// Scrolls until `e` can be tapped (a List draws its rows lazily).
    @discardableResult
    private func reveal(_ e: XCUIElement, in app: XCUIApplication, up: Bool = true, tries: Int = 10) -> Bool {
        if e.waitForExistence(timeout: 5) && e.isHittable { return true }
        for _ in 0 ..< tries {
            if up { app.swipeUp() } else { app.swipeDown() }
            if e.exists && e.isHittable { return true }
        }
        if !up { return reveal(e, in: app, up: true, tries: tries) }
        return e.exists && e.isHittable
    }

    private func tapLabel(_ label: String, in app: XCUIApplication) -> Bool {
        let candidates = [app.cells[label], app.buttons[label], app.staticTexts[label]].map(\.firstMatch)
        for i in 0 ..< 8 {
            if let e = candidates.first(where: { $0.exists && $0.isHittable }) {
                e.tap()
                Thread.sleep(forTimeInterval: 1)
                return true
            }
            if i == 0 { _ = candidates[0].waitForExistence(timeout: 5); continue }
            app.swipeUp()
        }
        print("AFLIVE NOTE no \(label) in \(app)")
        return false
    }

    /// A SwiftUI or UIKit switch: its own control, else its right end.
    private func toggle(_ sw: XCUIElement) {
        let before = sw.value as? String
        let inner = sw.switches.firstMatch
        if inner.exists && inner.isHittable { inner.tap() } else { sw.tap() }
        if waitUntil(2, { (sw.value as? String) != before }) { return }
        sw.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
        _ = waitUntil(2) { (sw.value as? String) != before }
    }

    private func focus(_ field: XCUIElement) {
        field.tap()
        let cont = safari.buttons["Continue"]
        if cont.waitForExistence(timeout: 1.5) { cont.tap(); field.tap() }
        Thread.sleep(forTimeInterval: 1.5)
    }

    private func dismissSafariIntro() {
        for label in ["Continue", "Not Now", "Close"] {
            let b = safari.buttons[label].firstMatch
            if b.waitForExistence(timeout: 1) { b.tap() }
        }
    }

    private func tapNext() {
        let next = safari.webViews.buttons["Next"].firstMatch
        if next.waitForExistence(timeout: 5) { next.tap() } else { safari.keyboards.buttons["go"].firstMatch.tap() }
        Thread.sleep(forTimeInterval: 2)
    }

    /// Text in Safari (where the AutoFill sheet shows) or SpringBoard: a label, a button or a cell, never a field.
    private func anyText(_ s: String) -> XCUIElement {
        anyMatching(NSPredicate(format: "label CONTAINS %@", s))
    }

    private func anyMatching(_ p: NSPredicate) -> XCUIElement {
        for app in [safari, springboard] {
            for q in [app.staticTexts, app.buttons, app.cells] {
                let e = q.matching(p).firstMatch
                if e.exists { return e }
            }
        }
        return safari.staticTexts.matching(p).firstMatch
    }

    /// A suggestion in the keyboard bar naming `user` (not the field itself, not the page's text).
    private func suggestion(containing user: String) -> XCUIElement {
        let p = NSPredicate(format: "label CONTAINS[c] %@", user)
        let inKeyboard = safari.keyboards.descendants(matching: .any).matching(p).firstMatch
        if inKeyboard.waitForExistence(timeout: 3) { return inKeyboard }
        let button = safari.buttons.matching(p).firstMatch
        if button.exists { return button }
        return springboard.buttons.matching(p).firstMatch
    }

    /// The bar's one-time code from Dreamshift (named by the login, iOS 18+).
    private func codeSuggestion() -> XCUIElement {
        for needle in [alice, "Dreamshift", "Example", "accounts.example.com"] {
            let e = suggestion(containing: needle)
            if e.exists { return e }
        }
        return safari.keyboards.buttons.matching(NSPredicate(format: "label CONTAINS[c] %@", "code")).firstMatch
    }

    /// The bar's key: iOS's choice of password manager, then Dreamshift's own list.
    private func openList(clearing field: XCUIElement? = nil) -> Bool {
        if let field {
            focus(field)
            if let v = field.value as? String, !v.isEmpty, v != "Enter code" {
                field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: v.count))
            }
        }
        let names = ["Passwords", "Passwords…", "Passwords...", "Other Passwords…", "AutoFill", "Password Options"]
        var key: XCUIElement?
        for n in names {
            let k = safari.keyboards.buttons[n].firstMatch
            if k.exists { key = k; break }
            let b = safari.buttons[n].firstMatch
            if b.exists && b.isHittable { key = b; break }
        }
        if key == nil {
            let k = safari.keyboards.buttons.matching(NSPredicate(format: "label CONTAINS[c] %@ OR identifier CONTAINS[c] %@", "assword", "key")).firstMatch
            if k.exists { key = k }
        }
        guard let key else { return false }
        print("AFLIVE NOTE key button: \(key.label)")
        key.tap()
        Thread.sleep(forTimeInterval: 2)
        shot("list-chooser")
        // Several password managers on: iOS asks which one.
        for app in [safari, springboard] {
            let pick = [app.menuItems["Dreamshift"], app.buttons["Dreamshift"], app.cells["Dreamshift"]].map(\.firstMatch).first { $0.exists && $0.isHittable }
            if let pick { pick.tap(); Thread.sleep(forTimeInterval: 2); break }
        }
        return waitUntil(10) { [self] in safari.buttons["Cancel"].exists || springboard.buttons["Cancel"].exists }
    }

    private func closeList() {
        let cancel = safari.buttons["Cancel"].firstMatch
        if cancel.exists { cancel.tap() } else if springboard.buttons["Cancel"].exists { springboard.buttons["Cancel"].firstMatch.tap() }
        Thread.sleep(forTimeInterval: 2)
    }
}
