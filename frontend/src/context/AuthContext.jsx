import React, { createContext, useContext, useEffect, useState } from "react";
import { api, getStoredToken, setLastUsername, setStoredToken } from "../api/client";

const AuthContext = createContext(null);

async function saveBrowserCredential(usernameValue, passwordValue, displayName) {
  if (
    typeof window === "undefined" ||
    typeof window.PasswordCredential !== "function" ||
    !navigator.credentials ||
    typeof navigator.credentials.store !== "function"
  ) {
    return;
  }
  try {
    const cred = new window.PasswordCredential({
      id: usernameValue,
      password: passwordValue,
      name: displayName || usernameValue,
    });
    await navigator.credentials.store(cred);
  } catch {
    // Silently ignore if the browser denies or skips credential storage
  }
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    const token = getStoredToken();
    if (!token) {
      setLoading(false);
      return;
    }

    api
      .getMe()
      .then((res) => {
        if (active) setUser(res.user);
      })
      .catch(() => {
        setStoredToken("");
        if (active) setUser(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    const handleUnauthorized = () => {
      setStoredToken("");
      setUser(null);
    };
    window.addEventListener("securedata:unauthorized", handleUnauthorized);
    return () => {
      active = false;
      window.removeEventListener("securedata:unauthorized", handleUnauthorized);
    };
  }, []);

  async function login(username, password) {
    const res = await api.login(username, password);
    const resolvedUsername = res.user?.employee_code || username;
    setStoredToken(res.token);
    setLastUsername(resolvedUsername);
    await saveBrowserCredential(resolvedUsername, password, res.user?.name);
    setUser(res.user);
    return res.user;
  }

  async function signup(username, name, password, inviteCode = "", organizationName = "") {
    const res = await api.signup(username, name, password, inviteCode, organizationName);
    const resolvedUsername = res.user?.employee_code || username;
    setStoredToken(res.token);
    setLastUsername(resolvedUsername);
    await saveBrowserCredential(resolvedUsername, password, res.user?.name);
    setUser(res.user);
    return res.user;
  }

  function logout() {
    setStoredToken("");
    setUser(null);
  }

  return (
    <AuthContext.Provider value={{ user, loading, login, signup, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
