import { neon } from "@neondatabase/serverless";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "node:crypto";
import { Resend } from "resend";

const sql = neon(process.env.DATABASE_URL);

const allowedOrigins = new Set(
  (process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map(x => x.trim())
    .filter(Boolean)
);

function cors(req, res) {
  const origin = req.headers.origin;

  if (origin && allowedOrigins.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }

  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Credentials", "true");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization"
  );
  res.setHeader(
    "Access-Control-Allow-Methods",
    "GET,POST,PUT,DELETE,OPTIONS"
  );
}

function response(res, status, data) {
  return res.status(status).json(data);
}

function getToken(req) {
  const header = req.headers.authorization || "";

  if (!header.startsWith("Bearer ")) {
    return null;
  }

  return header.substring(7);
}

async function authenticate(req) {
  const token = getToken(req);

  if (!token) {
    throw Object.assign(
      new Error("Authentication required"),
      { status: 401 }
    );
  }

  try {
    const decoded = jwt.verify(
      token,
      process.env.JWT_SECRET
    );

    const users = await sql`
      SELECT id, email, name, role
      FROM users
      WHERE id = ${String(decoded.sub)}
      AND is_active = true
      LIMIT 1
    `;

    if (!users.length) {
      throw new Error("User not found");
    }

    return users[0];

  } catch {
    throw Object.assign(
      new Error("Invalid or expired token"),
      { status: 401 }
    );
  }
}

function requireAdmin(user) {
  if (user.role !== "admin") {
    throw Object.assign(
      new Error("Admin access required"),
      { status: 403 }
    );
  }
}

function normalizeEmail(email) {
  return String(email || "")
    .trim()
    .toLowerCase();
}

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validPassword(password) {
  return (
    typeof password === "string" &&
    password.length >= 8 &&
    password.length <= 128
  );
}

function createToken(user) {
  return jwt.sign(
    {
      sub: String(user.id),
      role: user.role
    },
    process.env.JWT_SECRET,
    {
      expiresIn: "7d"
    }
  );
}

function safeUser(user) {
  return {
    id: String(user.id),
    email: user.email,
    name: user.name,
    role: user.role
  };
}

function generateOTP() {
  return String(
    crypto.randomInt(100000, 1000000)
  );
}

async function sendOTP(email, otp) {

  if (
    !process.env.RESEND_API_KEY ||
    !process.env.RESEND_FROM_EMAIL
  ) {
    console.log(
      `DEVELOPMENT OTP for ${email}: ${otp}`
    );

    return false;
  }

  const resend = new Resend(
    process.env.RESEND_API_KEY
  );

  await resend.emails.send({
    from: process.env.RESEND_FROM_EMAIL,
    to: email,
    subject:
      "TUKI TAKI STORES verification code",

    html: `
      <div style="font-family:Arial">
        <h2>TUKI TAKI STORES</h2>

        <p>Your verification code is:</p>

        <h1>${otp}</h1>

        <p>
          This code expires in 10 minutes.
        </p>
      </div>
    `
  });

  return true;
}

export default async function handler(req, res) {

  cors(req, res);

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  try {

    const url = new URL(
      req.url,
      "https://example.com"
    );

    const path =
      url.pathname
        .replace(/^\/api/, "")
        .replace(/\/+$/, "") || "/";

    const body = req.body || {};

    /* =========================
       HEALTH CHECK
    ========================= */

    if (
      req.method === "GET" &&
      path === "/health"
    ) {

      return response(res, 200, {
        ok: true,
        service: "TUKI TAKI STORES API"
      });

    }

    /* =========================
       REGISTER
    ========================= */

    if (
      req.method === "POST" &&
      path === "/auth/register"
    ) {

      const email =
        normalizeEmail(body.email);

      const name =
        String(body.name || "").trim();

      const password =
        body.password;

      if (!validEmail(email)) {
        return response(res, 400, {
          error: "Valid email required"
        });
      }

      if (!validPassword(password)) {
        return response(res, 400, {
          error:
            "Password must be 8-128 characters"
        });
      }

      if (
        name.length < 2 ||
        name.length > 80
      ) {

        return response(res, 400, {
          error:
            "Name must be between 2 and 80 characters"
        });

      }

      const existing = await sql`
        SELECT id
        FROM users
        WHERE email = ${email}
        LIMIT 1
      `;

      if (existing.length) {
        return response(res, 409, {
          error:
            "An account with this email already exists"
        });
      }

      const passwordHash =
        await bcrypt.hash(password, 12);

      const users = await sql`
        INSERT INTO users
        (
          email,
          name,
          password_hash,
          role,
          is_verified
        )

        VALUES
        (
          ${email},
          ${name},
          ${passwordHash},
          'user',
          false
        )

        RETURNING
          id,
          email,
          name,
          role
      `;

      const user = users[0];

      const otp =
        generateOTP();

      const otpHash =
        await bcrypt.hash(otp, 10);

      await sql`
        INSERT INTO email_otps
        (
          user_id,
          purpose,
          otp_hash,
          expires_at
        )

        VALUES
        (
          ${user.id},
          'verify',
          ${otpHash},
          NOW() + INTERVAL '10 minutes'
        )
      `;

      const emailSent =
        await sendOTP(
          email,
          otp
        );

      return response(res, 201, {

        message:
          "Account created. Verify your email.",

        user:
          safeUser(user),

        emailSent,

        ...(emailSent
          ? {}
          : {
              developmentOtp: otp
            })

      });

    }

    /* =========================
       VERIFY EMAIL
    ========================= */

    if (
      req.method === "POST" &&
      path === "/auth/verify-email"
    ) {

      const email =
        normalizeEmail(body.email);

      const otp =
        String(body.otp || "");

      const users = await sql`
        SELECT id
        FROM users
        WHERE email = ${email}
        LIMIT 1
      `;

      if (!users.length) {

        return response(res, 404, {
          error:
            "Account not found"
        });

      }

      const codes = await sql`
        SELECT
          id,
          otp_hash
        FROM email_otps
        WHERE user_id = ${users[0].id}
        AND purpose = 'verify'
        AND used_at IS NULL
        AND expires_at > NOW()
        ORDER BY created_at DESC
        LIMIT 1
      `;

      if (
        !codes.length ||
        !(await bcrypt.compare(
          otp,
          codes[0].otp_hash
        ))
      ) {

        return response(res, 400, {
          error:
            "Invalid or expired OTP"
        });

      }

      await sql`
        UPDATE email_otps
        SET used_at = NOW()
        WHERE id = ${codes[0].id}
      `;

      await sql`
        UPDATE users
        SET is_verified = true
        WHERE id = ${users[0].id}
      `;

      return response(res, 200, {
        message:
          "Email verified successfully"
      });

    }

    /* =========================
       LOGIN
    ========================= */

    if (
      req.method === "POST" &&
      path === "/auth/login"
    ) {

      const email =
        normalizeEmail(body.email);

      const password =
        body.password;

      const users = await sql`
        SELECT
          id,
          email,
          name,
          role,
          password_hash,
          is_verified
        FROM users
        WHERE email = ${email}
        AND is_active = true
        LIMIT 1
      `;

      if (
        !users.length ||
        !(await bcrypt.compare(
          password || "",
          users[0].password_hash
        ))
      ) {

        return response(res, 401, {
          error:
            "Invalid email or password"
        });

      }

      const user = users[0];

      if (
        process.env.REQUIRE_EMAIL_VERIFICATION ===
          "true" &&
        !user.is_verified
      ) {

        return response(res, 403, {
          error:
            "Please verify your email first"
        });

      }

      return response(res, 200, {

        token:
          createToken(user),

        user:
          safeUser(user)

      });

    }

    /* =========================
       CURRENT USER
    ========================= */

    if (
      req.method === "GET" &&
      path === "/auth/me"
    ) {

      const user =
        await authenticate(req);

      return response(res, 200, {
        user:
          safeUser(user)
      });

    }

    /* =========================
       PRODUCTS
    ========================= */

    if (
      req.method === "GET" &&
      path === "/products"
    ) {

      const products =
        await sql`
          SELECT
            p.*,
            COALESCE(
              AVG(r.rating),
              0
            ) AS average_rating,

            COUNT(r.id)::int
              AS review_count

          FROM products p

          LEFT JOIN reviews r
          ON r.product_id = p.id

          GROUP BY p.id

          ORDER BY p.created_at DESC
        `;

      return response(
        res,
        200,
        products
      );

    }

    /* =========================
       PRODUCT BY ID
    ========================= */

    if (
      req.method === "GET" &&
      path.startsWith("/products/")
    ) {

      const id =
        Number(
          path.split("/")[2]
        );

      const products =
        await sql`
          SELECT *
          FROM products
          WHERE id = ${id}
          LIMIT 1
        `;

      if (!products.length) {

        return response(res, 404, {
          error:
            "Product not found"
        });

      }

      return response(
        res,
        200,
        products[0]
      );

    }

    /* =========================
       ADMIN CREATE PRODUCT
    ========================= */

    if (
      req.method === "POST" &&
      path === "/products"
    ) {

      const user =
        await authenticate(req);

      requireAdmin(user);

      const name =
        String(body.name || "").trim();

      const price =
        Number(body.price);

      const description =
        String(
          body.description || ""
        );

      const imageURL =
        String(
          body.image_url || ""
        );

      const stock =
        Number(body.stock || 0);

      if (
        !name ||
        !Number.isFinite(price) ||
        price < 0
      ) {

        return response(res, 400, {
          error:
            "Invalid product data"
        });

      }

      const products =
        await sql`
          INSERT INTO products
          (
            name,
            price,
            description,
            image_url,
            stock
          )

          VALUES
          (
            ${name},
            ${price},
            ${description},
            ${imageURL},
            ${stock}
          )

          RETURNING *
        `;

      return response(
        res,
        201,
        products[0]
      );

    }

    /* =========================
       ADMIN UPDATE PRODUCT
    ========================= */

    if (
      req.method === "PUT" &&
      path.startsWith("/products/")
    ) {

      const user =
        await authenticate(req);

      requireAdmin(user);

      const id =
        Number(
          path.split("/")[2]
        );

      const products =
        await sql`
          UPDATE products

          SET
            name =
              COALESCE(
                ${body.name ?? null},
                name
              ),

            price =
              COALESCE(
                ${body.price == null
                  ? null
                  : Number(body.price)},
                price
              ),

            description =
              COALESCE(
                ${body.description ?? null},
                description
              ),

            image_url =
              COALESCE(
                ${body.image_url ?? null},
                image_url
              ),

            stock =
              COALESCE(
                ${body.stock == null
                  ? null
                  : Number(body.stock)},
                stock
              ),

            updated_at = NOW()

          WHERE id = ${id}

          RETURNING *
        `;

      if (!products.length) {

        return response(res, 404, {
          error:
            "Product not found"
        });

      }

      return response(
        res,
        200,
        products[0]
      );

    }

    /* =========================
       ADMIN DELETE PRODUCT
    ========================= */

    if (
      req.method === "DELETE" &&
      path.startsWith("/products/")
    ) {

      const user =
        await authenticate(req);

      requireAdmin(user);

      const id =
        Number(
          path.split("/")[2]
        );

      const deleted =
        await sql`
          DELETE FROM products
          WHERE id = ${id}
          RETURNING id
        `;

      if (!deleted.length) {

        return response(res, 404, {
          error:
            "Product not found"
        });

      }

      return response(res, 200, {
        message:
          "Product deleted"
      });

    }

    /* =========================
       UNKNOWN ROUTE
    ========================= */

    return response(res, 404, {
      error:
        "API route not found"
    });

  } catch (error) {

    console.error(error);

    return response(
      res,
      error.status || 500,
      {
        error:
          error.status
            ? error.message
            : "Internal server error"
      }
    );

  }

}
