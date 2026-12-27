import React, { useEffect, useState } from "react";
import { Eye, EyeOff, ShieldCheck } from "lucide-react";
import { api, getLastUsername } from "../api/client";
import { useAuth } from "../context/AuthContext";

const USERNAME_PATTERN = /^[A-Za-z0-9._-]+$/;

export function LoginPage() {
  const { login, signup } = useAuth();
  const [mode, setMode] = useState("login"); // "login" | "signup"

  // Shared / Sign-in fields
  const [username, setUsername] = useState(() => getLastUsername());
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  // Sign-up fields
  const [organizationName, setOrganizationName] = useState("");
  const [name, setName] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [inviteCode, setInviteCode] = useState("");
  const [inviteRequired, setInviteRequired] = useState(false);

  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    api
      .getSignupConfig()
      .then((res) => {
        if (active && res) setInviteRequired(Boolean(res.invite_required));
      })
      .catch(() => {
        // Leave inviteRequired false if backend is offline; server enforces rule either way
      });
    return () => {
      active = false;
    };
  }, []);

  function switchMode(nextMode) {
    setMode(nextMode);
    setError("");
    setPassword("");
    setConfirmPassword("");
    setInviteCode("");
    setShowPassword(false);
    if (nextMode === "signup" && username === "admin") {
      setUsername("");
    } else if (nextMode === "login" && username === "") {
      setUsername(getLastUsername());
    }
  }

  function validateSignup() {
    const cleanOrg = organizationName.trim();
    const cleanName = name.trim();
    const cleanUsername = username.trim();

    if (cleanOrg.length < 2 || cleanOrg.length > 120) {
      return "Organization name must be between 2 and 120 characters.";
    }
    if (cleanName.length < 2 || cleanName.length > 120) {
      return "Full name must be between 2 and 120 characters.";
    }
    if (
      cleanUsername.length < 3 ||
      cleanUsername.length > 64 ||
      !USERNAME_PATTERN.test(cleanUsername)
    ) {
      return "Username must be 3–64 characters and use only letters, numbers, dots, underscores, or hyphens.";
    }
    if (password.length < 8 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) {
      return "Password must be at least 8 characters and include a letter and a number.";
    }
    if (password !== confirmPassword) {
      return "Passwords do not match.";
    }
    if (inviteRequired && !inviteCode.trim()) {
      return "Invite code is required to create an account.";
    }
    return "";
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");

    if (mode === "signup") {
      const validationMsg = validateSignup();
      if (validationMsg) {
        setError(validationMsg);
        return;
      }
      setBusy(true);
      try {
        await signup(
          username.trim(),
          name.trim(),
          password,
          inviteCode.trim(),
          organizationName.trim()
        );
      } catch (err) {
        setError(err.message || "Unable to create account.");
      } finally {
        setBusy(false);
      }
      return;
    }

    setBusy(true);
    try {
      await login(username.trim(), password);
    } catch (err) {
      setError(err.message || "Authentication failed.");
    } finally {
      setBusy(false);
    }
  }

  const isSignup = mode === "signup";

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#FAFAFA] px-4 py-8">
      <div className="w-full max-w-[390px] bg-white border border-gray-200 rounded-md p-6">
        <div className="flex items-center gap-2.5 mb-5">
          <div className="w-7 h-7 rounded bg-[#1D4ED8] flex items-center justify-center text-white">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <div>
            <h1 className="text-[15px] font-semibold text-gray-900 leading-tight">
              SecureData DLP
            </h1>
            <p className="text-[11.5px] text-gray-500">Administrator Console</p>
          </div>
        </div>

        {/* Crisp segmented mode toggle */}
        <div
          role="tablist"
          aria-label="Authentication mode"
          className="grid grid-cols-2 p-0.5 mb-5 bg-gray-100 border border-gray-200 rounded-md"
        >
          <button
            type="button"
            role="tab"
            aria-selected={!isSignup}
            onClick={() => switchMode("login")}
            className={`py-1.5 text-[12.5px] font-medium rounded transition-colors ${
              !isSignup
                ? "bg-white text-gray-900 shadow-sm"
                : "text-gray-600 hover:text-gray-900"
            }`}
          >
            Sign in
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={isSignup}
            onClick={() => switchMode("signup")}
            className={`py-1.5 text-[12.5px] font-medium rounded transition-colors ${
              isSignup
                ? "bg-white text-gray-900 shadow-sm"
                : "text-gray-600 hover:text-gray-900"
            }`}
          >
            Sign up
          </button>
        </div>

        <form key={mode} method="post" onSubmit={handleSubmit} className="space-y-3.5" noValidate>
          {isSignup && (
            <>
              <div>
                <label
                  htmlFor="orgName"
                  className="block text-[12px] font-medium text-gray-700 mb-1"
                >
                  Organization Name
                </label>
                <input
                  id="orgName"
                  name="organization"
                  type="text"
                  autoComplete="organization"
                  placeholder="e.g., Acxiom Security"
                  required
                  value={organizationName}
                  onChange={(e) => setOrganizationName(e.target.value)}
                  className="w-full px-3 py-2 text-[13px] border border-gray-300 rounded-md bg-white text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-100 focus:border-[#1D4ED8]"
                />
              </div>

              <div>
                <label
                  htmlFor="fullName"
                  className="block text-[12px] font-medium text-gray-700 mb-1"
                >
                  Full Name
                </label>
                <input
                  id="fullName"
                  name="name"
                  type="text"
                  autoComplete="name"
                  placeholder="e.g., Priya Sharma"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full px-3 py-2 text-[13px] border border-gray-300 rounded-md bg-white text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-100 focus:border-[#1D4ED8]"
                />
              </div>
            </>
          )}

          <div>
            <label
              htmlFor="username"
              className="block text-[12px] font-medium text-gray-700 mb-1"
            >
              Username
            </label>
            <input
              id="username"
              name="username"
              type="text"
              autoComplete="username"
              placeholder={isSignup ? "e.g., priya.admin" : "Enter your username"}
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full px-3 py-2 text-[13px] border border-gray-300 rounded-md bg-white text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-100 focus:border-[#1D4ED8]"
            />
          </div>

          <div>
            <label
              htmlFor="password"
              className="block text-[12px] font-medium text-gray-700 mb-1"
            >
              Password
            </label>
            <div className="relative">
              <input
                id="password"
                name="password"
                type={showPassword ? "text" : "password"}
                autoComplete={isSignup ? "new-password" : "current-password"}
                placeholder={isSignup ? "Min. 8 chars (letters + numbers)" : ""}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full pl-3 pr-9 py-2 text-[13px] border border-gray-300 rounded-md bg-white text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-100 focus:border-[#1D4ED8]"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? "Hide password" : "Show password"}
                className="absolute inset-y-0 right-0 flex items-center px-2.5 text-gray-400 hover:text-gray-700"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {isSignup && (
            <div>
              <label
                htmlFor="confirmPassword"
                className="block text-[12px] font-medium text-gray-700 mb-1"
              >
                Confirm Password
              </label>
              <input
                id="confirmPassword"
                name="confirm-password"
                type={showPassword ? "text" : "password"}
                autoComplete="new-password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="w-full px-3 py-2 text-[13px] border border-gray-300 rounded-md bg-white text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-100 focus:border-[#1D4ED8]"
              />
            </div>
          )}

          {isSignup && inviteRequired && (
            <div>
              <label
                htmlFor="inviteCode"
                className="block text-[12px] font-medium text-gray-700 mb-1"
              >
                Invite Code
              </label>
              <input
                id="inviteCode"
                name="invite-code"
                type="text"
                autoComplete="off"
                placeholder="Enter invite code"
                required
                value={inviteCode}
                onChange={(e) => setInviteCode(e.target.value)}
                className="w-full px-3 py-2 text-[13px] border border-gray-300 rounded-md bg-white text-gray-900 focus:outline-none focus:ring-2 focus:ring-blue-100 focus:border-[#1D4ED8]"
              />
            </div>
          )}

          {error && (
            <div className="px-3 py-2 text-[12.5px] bg-red-50 border border-red-200 text-red-700 rounded-md">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="w-full py-2 text-[13px] font-medium text-white bg-[#111827] hover:bg-gray-800 rounded-md disabled:opacity-50"
          >
            {busy
              ? isSignup
                ? "Creating account..."
                : "Signing in..."
              : isSignup
              ? "Create account"
              : "Sign in"}
          </button>
        </form>

        <div className="mt-4 text-center text-[12px] text-gray-600">
          {isSignup ? (
            <>
              Already have an account?{" "}
              <button
                type="button"
                onClick={() => switchMode("login")}
                className="font-medium text-[#1D4ED8] hover:underline"
              >
                Sign in
              </button>
            </>
          ) : (
            <>
              Need an administrator account?{" "}
              <button
                type="button"
                onClick={() => switchMode("signup")}
                className="font-medium text-[#1D4ED8] hover:underline"
              >
                Sign up
              </button>
            </>
          )}
        </div>

        <div className="mt-4 pt-4 border-t border-gray-200 text-[11.5px] text-gray-500 leading-relaxed">
          {isSignup ? (
            inviteRequired ? (
              <>
                Invite-protected organization registration is active. Your credentials are saved to
                the database for future sign-ins.
              </>
            ) : (
              <>
                Self-registration is enabled for local prototype evaluation. Production deployments
                should enforce SSO/OIDC or invite-only provisioning.
              </>
            )
          ) : (
            <>
              Local development defaults are configured in{" "}
              <code className="text-gray-700">.env.example</code>. Default account:{" "}
              <code className="text-gray-700">admin</code> /{" "}
              <code className="text-gray-700">SecureDataAdmin!2026</code>.
            </>
          )}
        </div>
      </div>
    </div>
  );
}
