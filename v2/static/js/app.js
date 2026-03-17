/**
 * TOTP Authenticator v2 — Frontend JavaScript
 * =============================================
 * Single-page app logic: auth, account management, OTP display, countdown timer.
 *
 * How it works:
 *   1. On page load, check sessionStorage for an auth token
 *   2. If token exists → show dashboard, load OTPs
 *   3. If no token → show login/register view
 *   4. All API calls include the token in the Authorization header
 *   5. A countdown timer refreshes OTPs every 30 seconds
 */

// ══════════════════════════════════════════════
// State
// ══════════════════════════════════════════════

// sessionStorage persists across page reloads but clears when the tab closes.
// This is a good middle ground: you stay logged in if you refresh, but
// closing the browser logs you out.
let authToken = sessionStorage.getItem("authToken");
let username = sessionStorage.getItem("username");

// Timer IDs (so we can clear them on logout)
let countdownInterval = null;
let timeRemaining = 30;

// ══════════════════════════════════════════════
// API Helper
// ══════════════════════════════════════════════

/**
 * Make an API call to the Flask backend.
 *
 * @param {string} method  - HTTP method (GET, POST, DELETE)
 * @param {string} path    - API path (e.g., "/api/login")
 * @param {object} body    - Request body (for POST requests)
 * @returns {object}       - Parsed JSON response
 * @throws {Error}         - If the response is not OK
 */
async function api(method, path, body = null) {
    const headers = { "Content-Type": "application/json" };

    // Include the auth token if we have one
    if (authToken) {
        headers["Authorization"] = "Bearer " + authToken;
    }

    const options = { method, headers };
    if (body) {
        options.body = JSON.stringify(body);
    }

    const response = await fetch(path, options);
    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.error || "Something went wrong");
    }

    return data;
}

// ══════════════════════════════════════════════
// Notifications
// ══════════════════════════════════════════════

/**
 * Show a notification banner at the top of the page.
 * Automatically hides after 3 seconds.
 *
 * @param {string} message - The message to show
 * @param {string} type    - "success" or "error"
 */
function showNotification(message, type) {
    const el = document.getElementById("notification");
    el.textContent = message;
    el.className = "notification " + type;

    // Trigger the CSS transition by removing 'hidden' then adding 'show'
    // (small delay needed so the browser registers the state change)
    requestAnimationFrame(() => {
        el.classList.add("show");
    });

    // Auto-hide after 3 seconds
    setTimeout(() => {
        el.classList.remove("show");
    }, 3000);
}

// ══════════════════════════════════════════════
// View Switching
// ══════════════════════════════════════════════

/** Show the login/register view, hide the dashboard. */
function showAuthView() {
    document.getElementById("auth-view").classList.remove("hidden");
    document.getElementById("dashboard-view").classList.add("hidden");
    stopCountdown();
}

/** Show the dashboard, hide the login/register view. */
function showDashboard() {
    document.getElementById("auth-view").classList.add("hidden");
    document.getElementById("dashboard-view").classList.remove("hidden");
    document.getElementById("display-username").textContent = username;
    loadOTPs();
}

/** Switch the auth form to show Login fields. */
function showLoginForm() {
    document.getElementById("login-form").classList.remove("hidden");
    document.getElementById("register-form").classList.add("hidden");
    document.getElementById("login-tab").classList.add("active");
    document.getElementById("register-tab").classList.remove("active");
}

/** Switch the auth form to show Register fields. */
function showRegisterForm() {
    document.getElementById("login-form").classList.add("hidden");
    document.getElementById("register-form").classList.remove("hidden");
    document.getElementById("login-tab").classList.remove("active");
    document.getElementById("register-tab").classList.add("active");
}

// ══════════════════════════════════════════════
// Authentication
// ══════════════════════════════════════════════

/**
 * Handle the Login form submission.
 * Sends credentials to /api/login, stores the token, shows dashboard.
 */
async function handleLogin(event) {
    event.preventDefault();

    const btn = document.getElementById("login-btn");
    const usernameInput = document.getElementById("login-username").value.trim();
    const password = document.getElementById("login-password").value;

    if (!usernameInput || !password) {
        showNotification("Please fill in all fields.", "error");
        return;
    }

    // Show loading state on the button
    setButtonLoading(btn, true);

    try {
        const data = await api("POST", "/api/login", {
            username: usernameInput,
            password: password,
        });

        // Save the auth token in sessionStorage
        authToken = data.token;
        username = data.username;
        sessionStorage.setItem("authToken", authToken);
        sessionStorage.setItem("username", username);

        showNotification("Welcome back, " + username + "!", "success");
        showDashboard();
    } catch (err) {
        showNotification(err.message, "error");
    } finally {
        setButtonLoading(btn, false);
    }
}

/**
 * Handle the Register form submission.
 * Validates inputs, sends to /api/register, auto-logs in on success.
 */
async function handleRegister(event) {
    event.preventDefault();

    const btn = document.getElementById("register-btn");
    const usernameInput = document.getElementById("register-username").value.trim();
    const password = document.getElementById("register-password").value;
    const confirm = document.getElementById("register-confirm").value;

    if (!usernameInput || !password || !confirm) {
        showNotification("Please fill in all fields.", "error");
        return;
    }

    if (password !== confirm) {
        showNotification("Passwords do not match.", "error");
        return;
    }

    if (password.length < 8) {
        showNotification("Password must be at least 8 characters.", "error");
        return;
    }

    setButtonLoading(btn, true);

    try {
        const data = await api("POST", "/api/register", {
            username: usernameInput,
            password: password,
        });

        // Auto-login after registration
        authToken = data.token;
        username = data.username;
        sessionStorage.setItem("authToken", authToken);
        sessionStorage.setItem("username", username);

        showNotification("Account created! Welcome, " + username + "!", "success");
        showDashboard();
    } catch (err) {
        showNotification(err.message, "error");
    } finally {
        setButtonLoading(btn, false);
    }
}

/** Log out: clear session, show auth view. */
async function handleLogout() {
    try {
        await api("POST", "/api/logout");
    } catch {
        // Even if the API call fails, clear local state
    }

    authToken = null;
    username = null;
    sessionStorage.removeItem("authToken");
    sessionStorage.removeItem("username");
    stopCountdown();

    // Clear form inputs
    document.getElementById("login-form").reset();
    document.getElementById("register-form").reset();

    showAuthView();
    showNotification("Logged out.", "success");
}

// ══════════════════════════════════════════════
// Account Management
// ══════════════════════════════════════════════

/**
 * Handle the Add Account form submission.
 * Validates inputs, sends to /api/accounts, refreshes the OTP list.
 */
async function handleAddAccount(event) {
    event.preventDefault();

    const accountName = document.getElementById("account-name").value.trim();
    const issuer = document.getElementById("account-issuer").value.trim();
    const secret = document.getElementById("account-secret").value.trim();

    if (!accountName || !secret) {
        showNotification("Account name and secret key are required.", "error");
        return;
    }

    try {
        await api("POST", "/api/accounts", {
            account_name: accountName,
            issuer: issuer,
            secret: secret,
        });

        // Clear the form
        document.getElementById("add-account-form").reset();
        showNotification("Account added!", "success");

        // Refresh OTPs to include the new account
        loadOTPs();
    } catch (err) {
        showNotification(err.message, "error");
    }
}

/**
 * Delete a TOTP account after confirmation.
 *
 * @param {number} accountId   - The account ID to delete
 * @param {string} accountName - The account name (shown in the confirm dialog)
 */
async function handleDeleteAccount(accountId, accountName) {
    // Ask for confirmation before deleting
    if (!confirm("Delete \"" + accountName + "\"?\n\nThis will permanently remove this account and its secret key.")) {
        return;
    }

    try {
        await api("DELETE", "/api/accounts/" + accountId);
        showNotification("\"" + accountName + "\" deleted.", "success");
        loadOTPs();
    } catch (err) {
        showNotification(err.message, "error");
    }
}

// ══════════════════════════════════════════════
// OTP Display & Countdown Timer
// ══════════════════════════════════════════════

/**
 * Fetch all OTPs from the backend and display them as cards.
 * Also starts/restarts the countdown timer.
 */
async function loadOTPs() {
    try {
        const data = await api("GET", "/api/otp");

        // Update timer
        timeRemaining = data.time_remaining;
        startCountdown();

        // Render the account cards
        renderAccounts(data.otps);
    } catch (err) {
        if (err.message === "Not authenticated") {
            // Token expired or invalid — go back to login
            handleLogout();
            return;
        }
        showNotification("Failed to load OTPs: " + err.message, "error");
    }
}

/**
 * Render account cards into the grid.
 *
 * @param {Array} otps - Array of { account_id, account_name, issuer, otp }
 */
function renderAccounts(otps) {
    const grid = document.getElementById("accounts-grid");
    const noAccounts = document.getElementById("no-accounts");

    if (otps.length === 0) {
        grid.innerHTML = "";
        noAccounts.classList.remove("hidden");
        return;
    }

    noAccounts.classList.add("hidden");

    grid.innerHTML = otps.map(function(item) {
        // Format the OTP with a space in the middle for readability
        // "048359" → "048 359"
        const formattedOtp = item.otp === "ERROR"
            ? "Decryption Error"
            : item.otp.substring(0, 3) + " " + item.otp.substring(3);

        const otpClass = item.otp === "ERROR" ? "otp-display error" : "otp-display";

        // Safely escape HTML to prevent XSS
        const safeName = escapeHtml(item.account_name);
        const safeIssuer = item.issuer ? escapeHtml(item.issuer) : "";

        return '<div class="account-card" data-id="' + item.account_id + '">'
            + '  <div class="account-card-header">'
            + '    <div>'
            + '      <div class="account-name">' + safeName + '</div>'
            + (safeIssuer ? '      <div class="account-issuer">' + safeIssuer + '</div>' : '')
            + '    </div>'
            + '  </div>'
            + '  <div class="' + otpClass + '" onclick="copyOTP(\'' + item.otp + '\')" title="Click to copy">'
            + formattedOtp
            + '  </div>'
            + '  <div class="account-card-footer">'
            + '    <span class="copy-hint">Click code to copy</span>'
            + '    <button class="btn btn-danger" onclick="handleDeleteAccount(' + item.account_id + ', \'' + safeName.replace(/'/g, "\\'") + '\')">'
            + '      Delete'
            + '    </button>'
            + '  </div>'
            + '</div>';
    }).join("");
}

/**
 * Copy an OTP code to the clipboard.
 *
 * @param {string} otp - The 6-digit OTP to copy
 */
async function copyOTP(otp) {
    if (otp === "ERROR") return;

    try {
        await navigator.clipboard.writeText(otp);
        showNotification("OTP copied!", "success");
    } catch {
        // Clipboard API might not be available (e.g., HTTP instead of HTTPS)
        showNotification("Couldn't copy — try selecting the code manually.", "error");
    }
}

/**
 * Start the countdown timer. Updates every second.
 * When the timer hits 0, automatically fetches fresh OTPs.
 */
function startCountdown() {
    // Clear any existing timer
    stopCountdown();

    updateTimerDisplay();

    countdownInterval = setInterval(function() {
        timeRemaining--;

        if (timeRemaining <= 0) {
            // Time's up — fetch fresh OTPs (which resets the timer)
            loadOTPs();
            return;
        }

        updateTimerDisplay();

        // When time is running low, add visual urgency to the OTP codes
        if (timeRemaining <= 5) {
            document.querySelectorAll(".otp-display:not(.error)").forEach(function(el) {
                el.classList.add("expiring");
            });
        }
    }, 1000);
}

/** Stop the countdown timer. */
function stopCountdown() {
    if (countdownInterval) {
        clearInterval(countdownInterval);
        countdownInterval = null;
    }
}

/** Update the timer bar width and seconds display. */
function updateTimerDisplay() {
    const bar = document.getElementById("timer-bar");
    const seconds = document.getElementById("timer-seconds");

    if (!bar || !seconds) return;

    const percentage = (timeRemaining / 30) * 100;
    bar.style.width = percentage + "%";
    seconds.textContent = timeRemaining;

    // Change bar color based on time remaining
    bar.classList.remove("warning", "danger");
    if (timeRemaining <= 5) {
        bar.classList.add("danger");
    } else if (timeRemaining <= 10) {
        bar.classList.add("warning");
    }

    // Remove "expiring" class from OTP codes when codes are fresh
    if (timeRemaining > 5) {
        document.querySelectorAll(".otp-display.expiring").forEach(function(el) {
            el.classList.remove("expiring");
        });
    }
}

// ══════════════════════════════════════════════
// Utilities
// ══════════════════════════════════════════════

/**
 * Toggle a button between normal and loading state.
 *
 * @param {HTMLElement} btn     - The button element
 * @param {boolean}     loading - True to show loading, false to restore
 */
function setButtonLoading(btn, loading) {
    btn.disabled = loading;
    btn.querySelector(".btn-text").classList.toggle("hidden", loading);
    btn.querySelector(".btn-loading").classList.toggle("hidden", !loading);
}

/**
 * Escape HTML special characters to prevent XSS.
 * Any user-provided text displayed in the page goes through this.
 *
 * @param {string} text - Raw text
 * @returns {string}    - HTML-safe text
 */
function escapeHtml(text) {
    const div = document.createElement("div");
    div.appendChild(document.createTextNode(text));
    return div.innerHTML;
}

// ══════════════════════════════════════════════
// Initialization
// ══════════════════════════════════════════════

document.addEventListener("DOMContentLoaded", function() {
    if (authToken) {
        // We have a saved token — try to load the dashboard
        showDashboard();
    } else {
        // No token — show the login screen
        showAuthView();
    }
});
