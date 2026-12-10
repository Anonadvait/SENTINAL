"use client";

import Link from "next/link";
import { SentinelBrand } from "./SentinelBrand";
import { usePathname, useRouter } from "next/navigation";
import { motion, useReducedMotion } from "framer-motion";
import { clearAuthSession } from "@/lib/api";
import { UserProfile } from "@/lib/types";

const NAV_ITEMS = [
  { label: "Overview", href: "/" },
  { label: "Alerts", href: "/alerts" },
  { label: "Investigations", href: "/investigations" },
  { label: "Reports", href: "/reports" },
  { label: "Settings", href: "/settings" },
];

interface NavigationProps {
  user?: UserProfile | null;
}

export function Navigation({ user }: NavigationProps) {
  const reduceMotion = useReducedMotion();
  const pathname = usePathname();
  const router = useRouter();

  const handleSignOut = () => {
    clearAuthSession();
    if (pathname !== "/") {
      router.replace("/");
    }
  };

  return (
    <header className="border-b border-[#cbd2ce] bg-[#f9f9f4] px-4 sm:px-6">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-x-4 lg:flex-nowrap">
        <div className="contents">
          <Link
            href="/"
            className="py-4 font-display text-lg font-semibold tracking-tight text-[#141519] transition-colors hover:text-[#2C5E8A]"
          >
            <SentinelBrand />
          </Link>

          <nav data-tour="nav-links" aria-label="Workspace" className="order-last flex w-full overflow-x-auto lg:order-none lg:w-auto lg:mr-auto">
            {NAV_ITEMS.map((item) => {
              const isActive =
                item.href === "/"
                  ? pathname === "/"
                  : pathname?.startsWith(item.href);

              return (
                <Link
                  key={item.href}
                  href={item.href}
                  aria-current={isActive ? "page" : undefined}
                  className={`relative flex-shrink-0 px-3 py-3 lg:py-4 text-sm font-medium transition-colors ${
                    isActive
                      ? "text-[#141519]"
                      : "text-[#52555E] hover:text-[#141519]"
                  }`}
                >
                  {item.label}
                  {isActive && (
                    <motion.span
                      layoutId="nav-active-underline"
                      transition={reduceMotion ? { duration: 0 } : { type: "spring", stiffness: 420, damping: 32 }}
                      className="absolute right-1 bottom-0 left-1 h-[2px] bg-[#141519]"
                    />
                  )}
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="flex items-center space-x-3 text-xs">
          {user && (
            <span className="hidden font-medium text-[#52555E] sm:inline">
              {user.username ? `@${user.username}` : user.full_name}
            </span>
          )}
          <motion.button
            type="button"
            whileTap={reduceMotion ? undefined : { scale: 0.96 }}
            onClick={() =>
              window.dispatchEvent(new Event("sentinel:start-tutorial"))
            }
            className="rounded-md border border-[#CFC8BC] bg-[#FAF8F5] px-3 py-1.5 font-medium text-[#141519] transition-colors hover:bg-[#F3F0EA]"
          >
            Tutorial
          </motion.button>
          <motion.button
            type="button"
            whileTap={reduceMotion ? undefined : { scale: 0.96 }}
            onClick={handleSignOut}
            className="rounded-md border border-[#CFC8BC] bg-white px-3 py-1.5 font-medium text-[#52555E] transition-colors hover:bg-[#F3F0EA] hover:text-[#141519]"
          >
            Sign Out
          </motion.button>
        </div>
      </div>
    </header>
  );
}
