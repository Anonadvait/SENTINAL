"use client";

import { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { loginUser } from "@/lib/api";

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();

  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [needsVerificationEmail, setNeedsVerificationEmail] = useState<string | null>(null);
  const [verifiedBanner, setVerifiedBanner] = useState(false);

  useEffect(() => {
    const emailParam = searchParams.get("email");
    const verifiedParam = searchParams.get("verified");
    if (emailParam) {
      setIdentifier(emailParam);
    }
    if (verifiedParam === "1") {
      setVerifiedBanner(true);
    }
  }, [searchParams]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNeedsVerificationEmail(null);

    if (!identifier.trim() || !password) {
      setError("Please enter your username or Gmail and password.");
      return;
    }

    setSubmitting(true);
    const res = await loginUser(identifier.trim(), password);
    setSubmitting(false);

    if (res.ok) {
      router.replace("/");
    } else {
      setError(res.error || "Invalid username/Gmail or password.");
      if (res.needsVerification && identifier.includes("@")) {
        setNeedsVerificationEmail(identifier.trim().toLowerCase());
      }
    }
  };

  return (
    <div className="mx-auto mt-6 max-w-md rounded-2xl border border-[#E5E0D8] bg-white p-8">
      <div className="border-b border-[#E5E0D8] pb-5">
        <h1 className="font-display text-2xl font-semibold tracking-tight text-[#141519]">
          Sign in to Sentinel
        </h1>
        <p className="mt-1.5 text-sm text-[#52555E]">
          Enter your username or Gmail to open your workspace.
        </p>
      </div>

      {verifiedBanner && (
        <div className="mt-5 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-800">
          Your Gmail is verified and your account is saved. Sign in below.
        </div>
      )}

      {error && (
        <div className="mt-5 rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-800">
          <div>{error}</div>
          {needsVerificationEmail && (
            <div className="mt-2">
              <Link
                href={`/register?verify=${encodeURIComponent(needsVerificationEmail)}`}
                className="font-medium underline text-[#141519]"
              >
                Verify your Gmail now
              </Link>
            </div>
          )}
        </div>
      )}

      <form onSubmit={handleSubmit} className="mt-6 space-y-5">
        <div>
          <label
            htmlFor="login-identifier"
            className="block text-sm font-medium text-[#141519]"
          >
            Username or Gmail
          </label>
          <input
            id="login-identifier"
            type="text"
            autoComplete="username"
            required
            value={identifier}
            onChange={(e) => setIdentifier(e.target.value)}
            placeholder="username or name@gmail.com"
            className="mt-1.5 w-full rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3.5 py-2.5 text-sm text-[#141519] placeholder-[#7B7E88] focus:border-[#2C5E8A] focus:bg-white focus:outline-none"
          />
        </div>

        <div>
          <label
            htmlFor="login-password"
            className="block text-sm font-medium text-[#141519]"
          >
            Password
          </label>
          <input
            id="login-password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Enter your password"
            className="mt-1.5 w-full rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3.5 py-2.5 text-sm text-[#141519] placeholder-[#7B7E88] focus:border-[#2C5E8A] focus:bg-white focus:outline-none"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-lg bg-[#141519] py-2.5 text-sm font-medium text-[#FAF8F5] transition-colors hover:bg-[#2C5E8A] disabled:opacity-50"
        >
          {submitting ? "Signing in..." : "Sign In"}
        </button>
      </form>

      <div className="mt-6 border-t border-[#E5E0D8] pt-5 text-center">
        <p className="text-sm text-[#52555E]">Don&apos;t have an account?</p>
        <Link
          href="/register"
          className="mt-3 block w-full rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] py-2.5 text-sm font-medium text-[#141519] transition-colors hover:bg-[#F3F0EA]"
        >
          Register New Account
        </Link>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="mx-auto mt-6 max-w-md rounded-2xl border border-[#E5E0D8] bg-white p-8 text-sm text-[#52555E]">
          Loading sign-in form...
        </div>
      }
    >
      <LoginForm />
    </Suspense>
  );
}
