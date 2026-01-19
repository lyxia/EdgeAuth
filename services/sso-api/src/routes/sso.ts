/**
 * SSO Routes
 */

import { Hono } from "hono";
import { errors } from "@deepracticex/error-handling";
import type { Env } from "../types";
import { SSOService, verifyPassword, generateToken, verifyToken } from "@edge-auth/core";

const app = new Hono<{ Bindings: Env }>();

/**
 * NOTE: SSO API only handles authentication/session management
 * User registration is handled by Account API (/account/register)
 * This ensures proper separation: Account API manages user lifecycle,
 * SSO API manages authentication sessions
 */

/**
 * SSO Login Handler
 * POST /sso/login
 *
 * Supports both:
 * - application/json (API clients)
 * - application/x-www-form-urlencoded (HTML forms)
 */
app.post("/sso/login", async (c) => {
  try {
    // Parse request body based on content type
    const contentType = c.req.header("content-type") || "";
    let email: string;
    let password: string;
    let redirectUri: string;
    let state: string | undefined;

    if (contentType.includes("application/json")) {
      // API request
      const body = await c.req.json<{
        email: string;
        password: string;
        redirectUri: string;
        state?: string;
      }>();
      email = body.email;
      password = body.password;
      redirectUri = body.redirectUri;
      state = body.state;
    } else {
      // Form submission
      const formData = await c.req.parseBody();
      email = formData.email as string;
      password = formData.password as string;
      redirectUri = formData.redirect_uri as string;
      state = formData.state as string | undefined;
    }

    // Find user by email
    const user = await c.env.DB.prepare(
      "SELECT * FROM users WHERE email = ? LIMIT 1",
    )
      .bind(email.toLowerCase())
      .first<any>();

    if (!user) {
      throw errors.unauthorized("Invalid credentials");
    }

    // Verify password
    const isValid = await verifyPassword(password, user.password_hash);
    if (!isValid) {
      throw errors.unauthorized("Invalid credentials");
    }

    // Create user object for JWT
    const userObj = {
      id: user.id, // generateToken 需要 id 字段
      userId: user.id, // 保持兼容性
      email: user.email,
      username: user.username,
      emailVerified: user.email_verified === 1,
      emailVerifiedAt: user.email_verified_at,
      createdAt: user.created_at,
      updatedAt: user.updated_at,
    };

    // Generate JWT token first (without sessionId)
    const tempToken = await generateToken(userObj, {
      secret: c.env.JWT_SECRET,
      expiresIn: 86400, // 24 hours
    });

    // Create SSO session
    const ssoService = new SSOService({ db: c.env.DB });
    const session = await ssoService.createSession({
      userId: user.id,
      token: tempToken,
      expiresIn: 86400,
    });

    // Regenerate JWT token with sessionId
    const token = await generateToken(
      userObj,
      {
        secret: c.env.JWT_SECRET,
        expiresIn: 86400, // 24 hours
      },
      session.sessionId,
    );

    // Update session with new token
    await c.env.DB.prepare(
      "UPDATE sso_sessions SET token = ? WHERE session_id = ?",
    )
      .bind(token, session.sessionId)
      .run();

    // Redirect to application with token
    const redirectUrl = new URL(redirectUri);
    redirectUrl.searchParams.set("token", token);
    if (state) {
      redirectUrl.searchParams.set("state", state);
    }

    return c.redirect(redirectUrl.toString(), 302);
  } catch (error: any) {
    return c.json({ error: error.message }, error.status || 400);
  }
});

/**
 * SSO Token Verification
 * POST /sso/verify
 */
app.post("/sso/verify", async (c) => {
  try {
    const body = await c.req.json<{ token: string }>();
    const { token } = body;

    // Verify JWT token first
    const payload = await verifyToken(token, c.env.JWT_SECRET);
    console.log("JWT payload:", JSON.stringify(payload, null, 2));

    // Map JWT standard fields to SSOTokenPayload
    const ssoPayload = {
      ...payload,
      userId: payload.sub || payload.userId,
    };

    // Initialize SSO service
    const ssoService = new SSOService({
      db: c.env.DB,
    });

    // Verify SSO session
    const verification = await ssoService.verifyToken(token, ssoPayload);
    console.log("SSO verification:", JSON.stringify(verification, null, 2));

    return c.json({
      valid: verification.valid,
      userId: verification.userId,
      email: verification.email,
      username: verification.username,
      user: {
        id: verification.userId,
        email: verification.email,
        username: verification.username,
      },
    });
  } catch (error: any) {
    return c.json({ error: error.message }, 401);
  }
});

/**
 * SSO Logout
 * POST /sso/logout
 */
app.post("/sso/logout", async (c) => {
  try {
    const body = await c.req.json<{ token: string; redirect_uri?: string }>();
    const { token, redirect_uri } = body;

    // Verify JWT token to get sessionId
    const payload = await verifyToken(token, c.env.JWT_SECRET);

    // Initialize SSO service
    const ssoService = new SSOService({
      db: c.env.DB,
    });

    // Logout by sessionId
    await ssoService.logout(payload.sessionId);

    if (redirect_uri) {
      return c.redirect(redirect_uri, 302);
    }

    return c.json({ message: "Logged out successfully" });
  } catch (error: any) {
    return c.json({ error: error.message }, error.status || 400);
  }
});

/**
 * SSO Logout All Sessions
 * POST /sso/logout-all
 */
app.post("/sso/logout-all", async (c) => {
  try {
    const body = await c.req.json<{ token: string }>();
    const { token } = body;

    // Verify JWT token to get userId
    const payload = await verifyToken(token, c.env.JWT_SECRET);

    // Initialize SSO service
    const ssoService = new SSOService({
      db: c.env.DB,
    });

    // Logout all sessions for user
    await ssoService.logoutAll(payload.userId);

    return c.json({ message: "Logged out from all devices" });
  } catch (error: any) {
    return c.json({ error: error.message }, error.status || 400);
  }
});

/**
 * Get User Info
 * GET /sso/userinfo
 */
app.get("/sso/userinfo", async (c) => {
  try {
    const authHeader = c.req.header("Authorization");
    if (!authHeader?.startsWith("Bearer ")) {
      throw errors.unauthorized("Missing or invalid authorization header");
    }

    const token = authHeader.slice(7);

    // Verify JWT token first
    const payload = await verifyToken(token, c.env.JWT_SECRET);
    console.log("Userinfo JWT payload:", JSON.stringify(payload, null, 2));

    // Map JWT standard fields to SSOTokenPayload
    const ssoPayload = {
      ...payload,
      userId: payload.sub || payload.userId,
    };

    // Initialize SSO service
    const ssoService = new SSOService({
      db: c.env.DB,
    });

    // Verify SSO session
    const verification = await ssoService.verifyToken(token, ssoPayload);
    console.log("Userinfo verification:", JSON.stringify(verification, null, 2));

    return c.json({
      id: verification.userId,
      userId: verification.userId,
      email: verification.email,
      username: verification.username,
    });
  } catch (error: any) {
    return c.json({ error: error.message }, 401);
  }
});

export default app;
