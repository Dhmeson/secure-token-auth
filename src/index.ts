import crypto from "crypto";

type ExpiresIn = number | string;

interface TokenPayload {
  data: unknown;
  iat: number;
  exp: number;
}

interface AuthOptions {
  secret: string;
  expiresIn?: ExpiresIn;
}

interface AuthRequest {
  headers: {
    authorization?: string;
  };
  auth?: unknown;
}

interface AuthResponse {
  status: (code: number) => AuthResponse;
  json: (data: { error: string }) => void;
}

type NextFunction = () => void;

type AuthMiddleware = (req: AuthRequest, res: AuthResponse, next: NextFunction) => void;

type VerifyFunction = (token: string) => unknown;

function parseExpires(value: ExpiresIn): number {
  if (typeof value === "number") {
    return value * 1000;
  }

  const match = /^(\d+)(s|m|h|d)$/.exec(value);
  if (!match) throw new Error("expiresIn inválido");

  const num = Number(match[1]);
  const unit = match[2];

  const map: Record<string, number> = {
    s: 1000,
    m: 60000,
    h: 3600000,
    d: 86400000
  };

  return num * map[unit];
}

function createMiddleware(verify: VerifyFunction): AuthMiddleware {
  return function authMiddleware(req: AuthRequest, res: AuthResponse, next: NextFunction): void {
    const header = req.headers.authorization;

    if (!header) {
      res.status(401).json({ error: "Token não informado" });
      return;
    }

    const [, token] = header.split(" ");

    try {
      const payload = verify(token);
      req.auth = payload;
      next();
    } catch (err) {
      const error = err as Error;
      res.status(401).json({ error: error.message });
    }
  };
}

function getKey(secret: string): Buffer {
  return crypto.createHash("sha256").update(secret).digest();
}

export function generateToken(payload: unknown, secret: string, expiresIn: number): string {
  const key = getKey(secret);
  const iv = crypto.randomBytes(12);

  const body: TokenPayload = {
    data: payload,
    iat: Date.now(),
    exp: Date.now() + expiresIn
  };

  const bodyString = JSON.stringify(body);

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(bodyString, "utf8"),
    cipher.final()
  ]);

  const tag = cipher.getAuthTag();
  const content = Buffer.concat([iv, encrypted, tag]);

  const signature = crypto
    .createHmac("sha256", key)
    .update(content)
    .digest();

  return [
    iv.toString("base64"),
    encrypted.toString("base64"),
    tag.toString("base64"),
    signature.toString("base64")
  ].join(".");
}

export function verifyToken(token: string, secret: string): unknown {
  const parts = token.split(".");
  if (parts.length !== 4) throw new Error("Token inválido");

  const [ivB64, encB64, tagB64, sigB64] = parts;

  const key = getKey(secret);
  const iv = Buffer.from(ivB64, "base64");
  const encrypted = Buffer.from(encB64, "base64");
  const tag = Buffer.from(tagB64, "base64");
  const signature = Buffer.from(sigB64, "base64");

  const content = Buffer.concat([iv, encrypted, tag]);

  const expected = crypto
    .createHmac("sha256", key)
    .update(content)
    .digest();

  if (!crypto.timingSafeEqual(signature, expected)) {
    throw new Error("Assinatura inválida");
  }

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);

  const decrypted = Buffer.concat([
    decipher.update(encrypted),
    decipher.final()
  ]);

  const payload: TokenPayload = JSON.parse(decrypted.toString("utf8"));

  if (Date.now() > payload.exp) {
    throw new Error("Token expirado");
  }

  return payload.data;
}

interface AuthInstance {
  generate: (payload: unknown) => string;
  verify: (token: string) => unknown;
  middleware: () => AuthMiddleware;
}

export function createAuth(options: AuthOptions): AuthInstance {
  if (!options?.secret) {
    throw new Error("secret é obrigatório");
  }

  const expiresIn = parseExpires(options.expiresIn ?? "1h");

  return {
    generate(payload: unknown): string {
      return generateToken(payload, options.secret, expiresIn);
    },

    verify(token: string): unknown {
      return verifyToken(token, options.secret);
    },

    middleware(): AuthMiddleware {
      return createMiddleware(this.verify.bind(this));
    }
  };
}
