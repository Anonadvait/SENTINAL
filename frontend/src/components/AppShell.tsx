"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { SentinelBrand } from "./SentinelBrand";
import { usePathname, useRouter } from "next/navigation";
import {
  clearAuthSession,
  fetchCurrentUser,
  getAuthToken,
  getStoredUser,
} from "@/lib/api";
import { UserProfile } from "@/lib/types";
import { LandingPage } from "./LandingPage";
import { Navigation } from "./Navigation";
import { TutorialGuide } from "./TutorialGuide";

const AUTH_PAGES = ["/login", "/register"];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const isHomePage = pathname === "/";
  const isAuthPage = AUTH_PAGES.some((p) => pathname?.startsWith(p));

  const [checking, setChecking] = useState(true);
  const [user, setUser] = useState<UserProfile | null>(null);

  useEffect(() => {
    let active = true;

    const verifyAuth = async () => {
      const token = getAuthToken();

      // Home "/" renders LandingPage when unauthenticated, Overview when signed in
      if (isHomePage) {
        if (!token) {
          if (active) {
            setUser(null);
            setChecking(false);
          }
          return;
        }
        const cached = getStoredUser();
        if (active && cached) setUser(cached);

        const profile = await fetchCurrentUser();
        if (!active) return;
        if (!profile) {
          clearAuthSession();
          setUser(null);
        } else {
          setUser(profile);
        }
        setChecking(false);
        return;
      }

      // Login / Register pages
      if (isAuthPage) {
        if (token) {
          const verifiedUser = await fetchCurrentUser();
          if (active && verifiedUser) {
            setUser(verifiedUser);
            router.replace("/");
            return;
          }
        }
        if (active) {
          setUser(null);
          setChecking(false);
        }
        return;
      }

      // Protected dashboard routes (/alerts, /investigations, /reports, /settings)
      if (!token) {
        clearAuthSession();
        if (active) {
          setUser(null);
          setChecking(false);
          router.replace("/login");
        }
        return;
      }

      const cached = getStoredUser();
      if (active && cached) {
        setUser(cached);
      }

      const profile = await fetchCurrentUser();
      if (!active) return;

      if (!profile) {
        clearAuthSession();
        setUser(null);
        setChecking(false);
        router.replace("/login");
        return;
      }

      setUser(profile);
      setChecking(false);
    };

    const handleAuthChanged = () => {
      if (!active) return;
      if (!getAuthToken()) {
        setUser(null);
        setChecking(false);
        if (!isHomePage && !isAuthPage) {
          router.replace("/login");
        }
      } else {
        verifyAuth();
      }
    };

    window.addEventListener("sentinel:auth-changed", handleAuthChanged);
    window.addEventListener("storage", handleAuthChanged);

    verifyAuth();
    return () => {
      active = false;
      window.removeEventListener("sentinel:auth-changed", handleAuthChanged);
      window.removeEventListener("storage", handleAuthChanged);
    };
  }, [pathname, isHomePage, isAuthPage, router]);

  // Public auth pages (/login, /register)
  if (isAuthPage) {
    return (
      <div className="min-h-screen bg-[#f9f9f4] text-[#152d40]">
        <header className="border-b border-[#cbd2ce] bg-[#f9f9f4] px-5 py-5">
          <div className="mx-auto flex max-w-6xl items-center justify-between">
            <Link
              href="/"
              className="font-display text-lg font-semibold tracking-tight text-[#141519]"
            >
              <SentinelBrand />
            </Link>
            <Link
              href="/"
              className="text-sm font-medium text-[#52555E] hover:text-[#141519] transition-colors"
            >
              Back to Home
            </Link>
          </div>
        </header>
        <main className="mx-auto max-w-6xl px-4 py-6 sm:px-6 sm:py-10">{children}</main>
      </div>
    );
  }

  // Home "/" while checking session or unauthenticated
  if (isHomePage && !checking && !user) {
    return <LandingPage />;
  }

  if (checking || !user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#FAF8F5] text-sm text-[#52555E]">
        Loading Sentinel...
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#f9f9f4] text-[#152d40]">
      <Navigation user={user} />
      <main className="mx-auto max-w-6xl px-6 py-8">{children}</main>
      <TutorialGuide />
    </div>
  );
}
