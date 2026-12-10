"use client";

import { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import {
  registerUser,
  resendGmailCode,
  verifyGmailCode,
} from "@/lib/api";

function RegisterForm() {
  const router = useRouter();
  const searchParams = useSearchParams();

  const [step, setStep] = useState<"details" | "verify">("details");

  const [fullName, setFullName] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [dateOfBirth, setDateOfBirth] = useState("");
  const [email, setEmail] = useState("");

  const [verifyEmail, setVerifyEmail] = useState("");
  const [code, setCode] = useState("");
  const [devCode, setDevCode] = useState<string | null>(null);
  const [deliveryMode, setDeliveryMode] = useState<"smtp" | "local_preview">("smtp");

  const [submitting, setSubmitting] = useState(false);
  const [resending, setResending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const pendingEmail = searchParams.get("verify");
    if (pendingEmail) {
      setVerifyEmail(pendingEmail.trim().toLowerCase());
      setStep("verify");
    }
  }, [searchParams]);

  const handleRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);

    const cleanedEmail = email.trim().toLowerCase();
    if (!cleanedEmail.endsWith("@gmail.com")) {
      setError("Please enter a valid Gmail address ending in @gmail.com.");
      return;
    }

    setSubmitting(true);
    const res = await registerUser({
      full_name: fullName.trim(),
      username: username.trim().toLowerCase(),
      password,
      date_of_birth: dateOfBirth,
      email: cleanedEmail,
    });
    setSubmitting(false);

    if (!res.ok || !res.data) {
      setError(res.error || "Could not create account.");
      return;
    }

    setVerifyEmail(res.data.email);
    setDeliveryMode(res.data.verification_delivery);
    setDevCode(res.data.dev_verification_code || null);
    setMessage(res.data.message);
    setStep("verify");
  };

  const handleVerifySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);

    if (code.trim().length !== 6) {
      setError("Please enter the 6-digit verification code.");
      return;
    }

    setSubmitting(true);
    const res = await verifyGmailCode(verifyEmail, code.trim());
    setSubmitting(false);

    if (!res.ok) {
      setError(res.error || "Verification failed.");
      return;
    }

    try {
      localStorage.setItem(
        "sentinel_pending_tutorial_email",
        verifyEmail.toLowerCase()
      );
    } catch {
      // ignore storage errors
    }

    router.replace(`/login?verified=1&email=${encodeURIComponent(verifyEmail)}`);
  };

  const handleResend = async () => {
    setError(null);
    setMessage(null);
    setResending(true);
    const res = await resendGmailCode(verifyEmail);
    setResending(false);

    if (!res.ok || !res.data) {
      setError(res.error || "Could not resend verification code.");
      return;
    }

    setDeliveryMode(res.data.verification_delivery);
    setDevCode(res.data.dev_verification_code || null);
    setMessage(res.data.message);
  };

  return (
    <div className="mx-auto mt-4 max-w-md rounded-2xl border border-[#E5E0D8] bg-white p-8">
      <div className="border-b border-[#E5E0D8] pb-5">
        <p className="text-xs font-medium text-[#2C5E8A]">
          {step === "details" ? "Step 1 of 2" : "Step 2 of 2"}
        </p>
        <h1 className="mt-1 font-display text-2xl font-semibold tracking-tight text-[#141519]">
          {step === "details" ? "Create an account" : "Verify your Gmail"}
        </h1>
      </div>

      {message && (
        <div className="mt-5 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-800">
          {message}
        </div>
      )}

      {error && (
        <div className="mt-5 rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-800">
          {error}
        </div>
      )}

      {step === "details" ? (
        <form onSubmit={handleRegisterSubmit} className="mt-6 space-y-4">
          <div>
            <label
              htmlFor="reg-name"
              className="block text-sm font-medium text-[#141519]"
            >
              Name
            </label>
            <input
              id="reg-name"
              type="text"
              required
              minLength={2}
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              placeholder="Your full name"
              className="mt-1.5 w-full rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3.5 py-2.5 text-sm text-[#141519] placeholder-[#7B7E88] focus:border-[#2C5E8A] focus:bg-white focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="reg-username"
              className="block text-sm font-medium text-[#141519]"
            >
              Username
            </label>
            <input
              id="reg-username"
              type="text"
              required
              minLength={3}
              maxLength={50}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Choose a unique username"
              className="mt-1.5 w-full rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3.5 py-2.5 text-sm text-[#141519] placeholder-[#7B7E88] focus:border-[#2C5E8A] focus:bg-white focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="reg-password"
              className="block text-sm font-medium text-[#141519]"
            >
              Password
            </label>
            <input
              id="reg-password"
              type="password"
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="At least 8 characters"
              className="mt-1.5 w-full rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3.5 py-2.5 text-sm text-[#141519] placeholder-[#7B7E88] focus:border-[#2C5E8A] focus:bg-white focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="reg-dob"
              className="block text-sm font-medium text-[#141519]"
            >
              Date of Birth
            </label>
            <input
              id="reg-dob"
              type="date"
              required
              value={dateOfBirth}
              onChange={(e) => setDateOfBirth(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3.5 py-2.5 text-sm text-[#141519] focus:border-[#2C5E8A] focus:bg-white focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="reg-gmail"
              className="block text-sm font-medium text-[#141519]"
            >
              Gmail
            </label>
            <input
              id="reg-gmail"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="yourname@gmail.com"
              className="mt-1.5 w-full rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3.5 py-2.5 text-sm text-[#141519] placeholder-[#7B7E88] focus:border-[#2C5E8A] focus:bg-white focus:outline-none"
            />
            <p className="mt-1.5 text-xs text-[#7B7E88]">
              We will verify this Gmail. Once verified, it cannot be used to
              register again.
            </p>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-[#141519] py-2.5 text-sm font-medium text-[#FAF8F5] transition-colors hover:bg-[#2C5E8A] disabled:opacity-50"
          >
            {submitting ? "Creating account..." : "Register & Verify Gmail"}
          </button>
        </form>
      ) : (
        <form onSubmit={handleVerifySubmit} className="mt-6 space-y-5">
          <div className="rounded-lg border border-[#E5E0D8] bg-[#FAF8F5] p-3.5 text-sm">
            <div className="text-xs text-[#7B7E88]">Verifying Gmail</div>
            <div className="mt-0.5 font-medium text-[#141519]">{verifyEmail}</div>
          </div>

          {deliveryMode === "local_preview" && devCode && (
            <div className="rounded-lg border border-[#CFC8BC] bg-[#F3F0EA] p-3.5 text-sm text-[#141519]">
              <div className="text-xs text-[#52555E]">Local verification mode</div>
              <div className="mt-1">
                Your 6-digit code is:{" "}
                <span className="font-mono font-semibold tracking-widest">
                  {devCode}
                </span>
              </div>
            </div>
          )}

          <div>
            <label
              htmlFor="verify-code"
              className="block text-sm font-medium text-[#141519]"
            >
              6-Digit Verification Code
            </label>
            <input
              id="verify-code"
              type="text"
              inputMode="numeric"
              maxLength={6}
              required
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
              placeholder="Enter 6-digit code"
              className="mt-1.5 w-full rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] px-3.5 py-2.5 font-mono text-base tracking-widest text-[#141519] placeholder-[#7B7E88] focus:border-[#2C5E8A] focus:bg-white focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-[#141519] py-2.5 text-sm font-medium text-[#FAF8F5] transition-colors hover:bg-[#2C5E8A] disabled:opacity-50"
          >
            {submitting ? "Verifying..." : "Verify Gmail"}
          </button>

          <button
            type="button"
            disabled={resending}
            onClick={handleResend}
            className="w-full rounded-lg border border-[#CFC8BC] bg-white py-2.5 text-sm font-medium text-[#52555E] transition-colors hover:bg-[#F3F0EA] hover:text-[#141519] disabled:opacity-50"
          >
            {resending ? "Sending new code..." : "Resend Verification Code"}
          </button>
        </form>
      )}

      <div className="mt-6 border-t border-[#E5E0D8] pt-5 text-center">
        <p className="text-sm text-[#52555E]">Already have an account?</p>
        <Link
          href="/login"
          className="mt-3 block w-full rounded-lg border border-[#CFC8BC] bg-[#FAF8F5] py-2.5 text-sm font-medium text-[#141519] transition-colors hover:bg-[#F3F0EA]"
        >
          Back to Sign In
        </Link>
      </div>
    </div>
  );
}

export default function RegisterPage() {
  return (
    <Suspense
      fallback={
        <div className="mx-auto mt-4 max-w-md rounded-2xl border border-[#E5E0D8] bg-white p-8 text-sm text-[#52555E]">
          Loading registration form...
        </div>
      }
    >
      <RegisterForm />
    </Suspense>
  );
}
