"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { motion } from "framer-motion";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Eye, EyeOff, ShieldCheck, AlertCircle } from "lucide-react";
import { toast } from "sonner";
import { useAuthStore } from "@/store/auth-store";

const loginSchema = z.object({
  email: z.string().email("Enter a valid email address"),
  password: z.string().min(1, "Password is required"),
  mfa_code: z.string().optional(),
});

type LoginForm = z.infer<typeof loginSchema>;

export default function LoginPage() {
  const router = useRouter();
  const { login, isLoading } = useAuthStore();
  const [showPassword, setShowPassword] = useState(false);
  const [requiresMfa, setRequiresMfa] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const { register, handleSubmit, formState: { errors } } = useForm<LoginForm>({
    resolver: zodResolver(loginSchema),
  });

  const onSubmit = async (data: LoginForm) => {
    setError(null);
    try {
      await login(data.email, data.password, data.mfa_code);
      toast.success("Welcome back!");
      router.push("/dashboard");
    } catch (err: unknown) {
      const axiosErr = err as { response?: { data?: { detail?: string }; status?: number } };
      const detail = axiosErr?.response?.data?.detail;
      if (detail === "MFA code required") {
        setRequiresMfa(true);
        return;
      }
      setError(detail || "Invalid credentials. Please try again.");
    }
  };

  return (
    <div className="min-h-screen bg-[#F8FAFC] flex">
      {/* Left panel */}
      <div className="hidden lg:flex lg:w-1/2 bg-white border-r border-gray-100 flex-col justify-between p-12">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary-600">
            <ShieldCheck className="h-5 w-5 text-white" />
          </div>
          <span className="text-lg font-semibold text-gray-900">CyberNexus XDR</span>
        </div>

        <div>
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6 }}
          >
            <div className="mb-8 inline-flex items-center gap-2 rounded-full bg-primary-50 px-4 py-2 text-sm font-medium text-primary-700">
              Enterprise Security Platform
            </div>
            <h1 className="text-4xl font-bold text-gray-900 leading-tight mb-4">
              Unified cyber defense,<br />
              <span className="text-primary-600">AI-powered.</span>
            </h1>
            <p className="text-lg text-gray-500 leading-relaxed">
              Extended Detection and Response for Fortune 500 and government organizations.
              Centralize your entire security operations in one platform.
            </p>
          </motion.div>

          <div className="mt-12 grid grid-cols-2 gap-6">
            {[
              { label: "Assets monitored", value: "50K+" },
              { label: "Threats blocked", value: "2.4M+" },
              { label: "Incidents resolved", value: "99.1%" },
              { label: "Uptime SLA", value: "99.99%" },
            ].map((stat) => (
              <div key={stat.label} className="rounded-xl border border-gray-100 bg-[#F8FAFC] p-4">
                <div className="text-2xl font-bold text-gray-900">{stat.value}</div>
                <div className="text-sm text-gray-500 mt-1">{stat.label}</div>
              </div>
            ))}
          </div>
        </div>

        <p className="text-sm text-gray-400">
          © 2024 CyberNexus XDR. Enterprise-grade security operations.
        </p>
      </div>

      {/* Right panel */}
      <div className="flex flex-1 items-center justify-center p-8">
        <motion.div
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4 }}
          className="w-full max-w-md"
        >
          <div className="mb-8 lg:hidden flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary-600">
              <ShieldCheck className="h-4 w-4 text-white" />
            </div>
            <span className="text-base font-semibold text-gray-900">CyberNexus XDR</span>
          </div>

          <div className="mb-8">
            <h2 className="text-2xl font-bold text-gray-900">Sign in to your account</h2>
            <p className="mt-2 text-sm text-gray-500">
              Don't have access?{" "}
              <Link href="/register" className="text-primary-600 hover:text-primary-700 font-medium">
                Request access
              </Link>
            </p>
          </div>

          <form onSubmit={handleSubmit(onSubmit)} className="space-y-5">
            {error && (
              <div className="flex items-center gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">
                <AlertCircle className="h-4 w-4 flex-shrink-0" />
                {error}
              </div>
            )}

            <div>
              <label className="block text-sm font-medium text-gray-700 mb-1.5">
                Email address
              </label>
              <input
                {...register("email")}
                type="email"
                autoComplete="email"
                placeholder="you@company.com"
                className="w-full rounded-lg border border-gray-200 bg-white px-4 py-2.5 text-sm text-gray-900
                           placeholder:text-gray-400 focus:border-primary-400 focus:outline-none focus:ring-2
                           focus:ring-primary-100 transition-colors"
              />
              {errors.email && (
                <p className="mt-1.5 text-xs text-red-600">{errors.email.message}</p>
              )}
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="block text-sm font-medium text-gray-700">Password</label>
                <Link href="/forgot-password" className="text-xs text-primary-600 hover:text-primary-700">
                  Forgot password?
                </Link>
              </div>
              <div className="relative">
                <input
                  {...register("password")}
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
                  placeholder="••••••••"
                  className="w-full rounded-lg border border-gray-200 bg-white px-4 py-2.5 text-sm text-gray-900
                             placeholder:text-gray-400 focus:border-primary-400 focus:outline-none focus:ring-2
                             focus:ring-primary-100 pr-10 transition-colors"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-400 hover:text-gray-600"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              {errors.password && (
                <p className="mt-1.5 text-xs text-red-600">{errors.password.message}</p>
              )}
            </div>

            {requiresMfa && (
              <motion.div
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: "auto" }}
              >
                <label className="block text-sm font-medium text-gray-700 mb-1.5">
                  Authenticator Code
                </label>
                <input
                  {...register("mfa_code")}
                  type="text"
                  placeholder="000000"
                  maxLength={6}
                  className="w-full rounded-lg border border-gray-200 bg-white px-4 py-2.5 text-sm text-gray-900
                             placeholder:text-gray-400 focus:border-primary-400 focus:outline-none focus:ring-2
                             focus:ring-primary-100 tracking-widest text-center font-mono text-lg transition-colors"
                />
              </motion.div>
            )}

            <button
              type="submit"
              disabled={isLoading}
              className="w-full rounded-lg bg-primary-600 py-2.5 text-sm font-semibold text-white
                         hover:bg-primary-700 focus:outline-none focus:ring-2 focus:ring-primary-500
                         focus:ring-offset-2 disabled:opacity-60 disabled:cursor-not-allowed
                         transition-colors"
            >
              {isLoading ? "Signing in..." : "Sign in"}
            </button>
          </form>

          <div className="mt-8 rounded-xl border border-amber-100 bg-amber-50 p-4">
            <p className="text-xs font-medium text-amber-800 mb-2">Demo Credentials</p>
            <p className="text-xs text-amber-700 font-mono">admin@cybernexus.io</p>
            <p className="text-xs text-amber-700 font-mono">Admin@CyberNexus2024!</p>
          </div>
        </motion.div>
      </div>
    </div>
  );
}
