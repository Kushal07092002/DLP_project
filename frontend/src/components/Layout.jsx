import React, { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import {
  LayoutDashboard,
  ShieldAlert,
  SlidersHorizontal,
  ListChecks,
  FileText,
  Settings,
  ShieldCheck,
  LogOut,
} from "lucide-react";
import { api } from "../api/client";
import { useAuth } from "../context/AuthContext";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/incidents", label: "Incidents", icon: ShieldAlert },
  { to: "/policies", label: "Policies", icon: SlidersHorizontal },
  { to: "/detection-rules", label: "Detection Rules", icon: ListChecks },
  { to: "/audit-logs", label: "Audit Logs", icon: FileText },
  { to: "/settings", label: "Settings", icon: Settings },
];

const PAGE_TITLES = {
  "/": "Overview",
  "/incidents": "Incident Management",
  "/policies": "Security Policies",
  "/detection-rules": "Detection Rules",
  "/audit-logs": "Audit Logs",
  "/settings": "Settings",
};

export function Layout() {
  const { user, logout } = useAuth();
  const location = useLocation();
  const [health, setHealth] = useState({ status: "checking", extension: { connected: false } });

  useEffect(() => {
    let active = true;
    const poll = () => {
      api
        .getOrgHealth()
        .then((res) => {
          if (active) setHealth(res);
        })
        .catch(() => {
          if (active) setHealth({ status: "offline", extension: { connected: false } });
        });
    };
    poll();
    const timer = setInterval(poll, 30000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  const title = PAGE_TITLES[location.pathname] || "SecureData Console";
  const backendOnline = health.status === "ok";
  const extConnected = Boolean(health.extension && health.extension.connected);

  return (
    <div className="min-h-screen flex bg-[#FAFAFA] text-[#111827]">
      {/* Compact enterprise sidebar */}
      <aside className="w-[220px] shrink-0 bg-white border-r border-gray-200 flex flex-col">
        <div className="h-[52px] px-4 flex items-center gap-2.5 border-b border-gray-200">
          <div className="w-6 h-6 rounded bg-[#1D4ED8] flex items-center justify-center text-white">
            <ShieldCheck className="w-3.5 h-3.5" />
          </div>
          <div className="leading-tight min-w-0">
            <div className="text-[13.5px] font-semibold tracking-tight text-gray-900">
              SecureData
            </div>
            <div className="text-[10.5px] text-gray-500 truncate">
              {user?.organization_name || "Enterprise DLP"}
            </div>
          </div>
        </div>

        <nav className="flex-1 p-2.5 space-y-0.5">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `flex items-center gap-2.5 px-2.5 py-1.5 rounded-md text-[13px] font-medium transition-colors ${
                  isActive
                    ? "bg-gray-100 text-gray-900"
                    : "text-gray-600 hover:text-gray-900 hover:bg-gray-50"
                }`
              }
            >
              <Icon className="w-4 h-4 shrink-0 text-gray-500" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="p-3 border-t border-gray-200 text-[11px] text-gray-500 leading-snug">
          Browser-only DLP prototype.
          <div className="text-gray-400 mt-0.5">No raw PII stored.</div>
        </div>
      </aside>

      {/* Main area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-[52px] bg-white border-b border-gray-200 px-6 flex items-center justify-between gap-4 shrink-0">
          <h1 className="text-[15px] font-semibold text-gray-900 tracking-tight truncate">
            {title}
          </h1>

          <div className="flex items-center gap-3 shrink-0">
            <div className="hidden sm:flex items-center gap-2 text-[11.5px]">
              <span
                className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full border ${
                  backendOnline
                    ? "bg-green-50 border-green-200 text-green-700"
                    : "bg-red-50 border-red-200 text-red-700"
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    backendOnline ? "bg-green-600" : "bg-red-600"
                  }`}
                />
                API {backendOnline ? "Connected" : "Offline"}
              </span>

              <span
                className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full border ${
                  extConnected
                    ? "bg-green-50 border-green-200 text-green-700"
                    : "bg-gray-50 border-gray-200 text-gray-600"
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    extConnected ? "bg-green-600" : "bg-gray-400"
                  }`}
                />
                Extension {extConnected ? "Active" : "Idle"}
              </span>
            </div>

            <div className="h-4 w-px bg-gray-200 hidden sm:block" />

            <div className="flex items-center gap-2.5">
              <div className="text-right leading-tight hidden md:block">
                <div className="text-[12.5px] font-medium text-gray-900">
                  {user?.name || "Admin"}
                </div>
                <div className="text-[11px] text-gray-500">{user?.employee_code}</div>
              </div>
              <button
                type="button"
                onClick={logout}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[12px] font-medium text-gray-700 bg-white border border-gray-200 rounded-md hover:bg-gray-50"
                title="Sign out"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Sign out</span>
              </button>
            </div>
          </div>
        </header>

        <main className="flex-1 p-6 overflow-x-hidden">
          <div className="max-w-[1280px] mx-auto">
            <Outlet context={{ health }} />
          </div>
        </main>
      </div>
    </div>
  );
}
