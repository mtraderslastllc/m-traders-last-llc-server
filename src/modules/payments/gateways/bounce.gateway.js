import crypto from "crypto";
import AppError from "../../../utils/AppError.js";
import { GATEWAYS, PAYMENT_STATUS } from "../constants.js";
import { getSuccessUrl, getWebhookUrl } from "../paymentConfig.js";

const REQUEST_TIMEOUT_MS = 20000;
const SIGNATURE_TOLERANCE_SECONDS = 300;
const PROVIDERS = new Set(["banxa", "wert", "merchantpayd"]);

const unwrap = (value) => {
    if (!value) return "";
    let text = String(value).trim();
    if (
        (text.startsWith('"') && text.endsWith('"')) ||
        (text.startsWith("'") && text.endsWith("'"))
    ) {
        text = text.slice(1, -1);
    }
    return text.replace(/\\n/g, "\n").trim();
};

const loadPrivateKey = (value) => {
    const pem = unwrap(value);
    if (!pem) return null;
    try {
        return crypto.createPrivateKey(pem);
    } catch {
        return null;
    }
};

const getBaseUrl = () =>
    (process.env.BOUNCE_BASE_URL || "https://api.bouncecredits.com/api/v1").replace(/\/+$/, "");

const getProvider = () => {
    const value = unwrap(process.env.BOUNCE_PROVIDER || "banxa").toLowerCase();
    return PROVIDERS.has(value) ? value : "banxa";
};

const isConfigured = () => Boolean(
    unwrap(process.env.BOUNCE_KEY_ID) &&
    loadPrivateKey(process.env.BOUNCE_PRIVATE_KEY) &&
    unwrap(process.env.BOUNCE_WEBHOOK_SECRET)
);

const signHeaders = (rawBody) => {
    const keyId = unwrap(process.env.BOUNCE_KEY_ID);
    const privateKey = loadPrivateKey(process.env.BOUNCE_PRIVATE_KEY);
    if (!keyId || !privateKey) {
        throw new AppError(500, "BounceMoney key could not sign the request.");
    }

    const timestamp = Math.floor(Date.now() / 1000);
    const canonical = Buffer.concat([
        Buffer.from(`${timestamp}.`),
        Buffer.from(rawBody),
    ]);
    const signature = crypto.sign(null, canonical, privateKey).toString("base64url");

    return {
        "X-BounceMoney-Key-Id": keyId,
        "X-BounceMoney-Timestamp": String(timestamp),
        "X-BounceMoney-Signature": `v1=${signature}`,
    };
};

const describeError = (body, fallback) => {
    if (!body || typeof body !== "object") return fallback;
    const message = body.message;
    if (typeof message === "string" && message.trim()) return message.trim();
    if (message && typeof message === "object") {
        const text = Object.entries(message)
            .map(([key, value]) => `${key}: ${Array.isArray(value) ? value.join(", ") : value}`)
            .join("; ");
        if (text) return text;
    }
    if (typeof body.error === "string" && body.error.trim()) return body.error.trim();
    return fallback;
};

const signedRequest = async (method, path, rawBody, orderId) => {
    let response;
    try {
        response = await fetch(`${getBaseUrl()}${path}`, {
            method,
            headers: {
                ...signHeaders(rawBody),
                ...(method === "GET" ? {} : {
                    "Content-Type": "application/json",
                    "Idempotency-Key": orderId,
                }),
            },
            body: method === "GET" ? undefined : rawBody,
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });
    } catch (error) {
        console.error(`[BOUNCE] ${method} ${path} failed for ${orderId}: ${error.message}`);
        throw new AppError(502, "BounceMoney is temporarily unreachable. Please try again.");
    }

    const text = await response.text();
    let body = null;
    if (text) {
        try {
            body = JSON.parse(text);
        } catch {
            body = { message: text.slice(0, 300) };
        }
    }
    if (response.status >= 200 && response.status < 300) return body;

    const message = describeError(body, "BounceMoney could not complete the request.");
    const code = body?.error || "";
    console.error(`[BOUNCE] ${method} ${path} rejected ${orderId}: ${response.status} ${code} ${message}`);
    const statusCode = response.status >= 400 && response.status < 500 ? response.status : 502;
    const error = new AppError(statusCode, message);
    error.failureReason = message;
    throw error;
};

const asAmount = (value) => {
    if (value === undefined || value === null || value === "") return undefined;
    const amount = Number(value);
    return Number.isFinite(amount) ? amount : undefined;
};

const mapSessionStatus = (status) => {
    if (status === "completed") return PAYMENT_STATUS.SUCCESS;
    if (status === "partially_paid" || status === "failed" || status === "expired") {
        return PAYMENT_STATUS.FAILED;
    }
    return PAYMENT_STATUS.PENDING;
};

const mapEventType = (eventType) => {
    if (eventType === "checkout.session.completed") return PAYMENT_STATUS.SUCCESS;
    if (
        eventType === "checkout.session.partially_paid" ||
        eventType === "checkout.session.failed" ||
        eventType === "checkout.session.expired"
    ) {
        return PAYMENT_STATUS.FAILED;
    }
    return PAYMENT_STATUS.PENDING;
};

const failureReasonFor = (status, source) => {
    if (status !== PAYMENT_STATUS.FAILED) return "";
    const providerStatus = source?.status || source?.type || "";
    if (providerStatus === "partially_paid" || providerStatus === "checkout.session.partially_paid") {
        const paid = source?.amount ?? source?.data?.amount;
        const expected = source?.expectedAmount ?? source?.data?.expectedAmount;
        const currency = source?.currency || source?.data?.currency || "USD";
        if (paid !== undefined && expected !== undefined) {
            return `BounceMoney received ${paid} ${currency} of the ${expected} ${currency} requested. This order was not marked paid.`;
        }
        return "BounceMoney received a partial payment. This order was not marked paid.";
    }
    if (providerStatus === "expired" || providerStatus === "checkout.session.expired") {
        return "The BounceMoney checkout expired before payment completed.";
    }
    return "The payment provider reported this payment as failed.";
};

const reportedAmount = (session, status) => {
    if (status !== PAYMENT_STATUS.SUCCESS) return undefined;
    const requested = asAmount(session?.metadata?.orderAmount);
    if (requested !== undefined) return requested;
    return undefined;
};

const readJsonBody = (req) => {
    if (!Buffer.isBuffer(req.body)) throw new AppError(400, "Invalid body");
    try {
        return JSON.parse(req.body.toString("utf8"));
    } catch {
        throw new AppError(400, "Invalid JSON");
    }
};

const createSession = async (paymentData) => {
    const orderId = String(paymentData.orderId || "").trim();
    const amount = Math.round(Number(paymentData.amount) * 100) / 100;
    const provider = getProvider();
    const email = String(paymentData.customerEmail || "").trim();
    const description = `Order: ${paymentData.title || "Service Package"}`.replace(/\s+/g, " ").trim().slice(0, 200);

    if (!orderId || orderId.length > 100) {
        throw new AppError(400, "This order reference is not accepted by BounceMoney.");
    }
    if (!Number.isFinite(amount) || amount <= 0) {
        throw new AppError(400, "BounceMoney requires a positive payment amount.");
    }
    if (!description) {
        throw new AppError(400, "BounceMoney requires a payment description.");
    }
    if (provider === "merchantpayd") {
        if (!email) throw new AppError(400, "An email address is required for BounceMoney Cash App.");
        if (amount < 3 || amount > 2000) {
            throw new AppError(400, "BounceMoney Cash App payments must be between 3 and 2000 USD.");
        }
    }

    if (!getWebhookUrl(GATEWAYS.BOUNCE)) {
        console.warn(`[BOUNCE] BACKEND_URL is not a public HTTPS URL. Set the Merchant Portal webhook to the public /api/payments/webhook/bounce endpoint before accepting live payments. Order ${orderId} can still be confirmed by status checks after the customer returns.`);
    }

    const payload = {
        fiatAmount: amount,
        fiat: paymentData.currency || "USD",
        referenceId: orderId,
        description,
        redirectUrl: getSuccessUrl(orderId),
        provider,
        metadata: { orderAmount: amount.toFixed(2) },
    };
    if (email) {
        payload.email = email;
        payload.customerReference = email.slice(0, 100);
    }

    const rawBody = JSON.stringify(payload);
    const result = await signedRequest("POST", "/checkout/sessions", rawBody, orderId);
    const session = result?.data;

    if (!session?.url || !/^https?:\/\//i.test(session.url)) {
        console.error(`[BOUNCE] checkout URL missing for ${orderId}`);
        throw new AppError(502, "Payment page could not be created. Please try again.");
    }

    if (mapSessionStatus(session.status) === PAYMENT_STATUS.FAILED) {
        const reason = failureReasonFor(PAYMENT_STATUS.FAILED, session) || "The payment could not be started.";
        const error = new AppError(402, reason);
        error.gatewayPaymentId = session.id || "";
        error.failureReason = reason;
        throw error;
    }

    return {
        checkoutUrl: session.url,
        gatewayPaymentId: session.id || "",
        raw: session,
    };
};

const inquireStatus = async ({ orderId, gatewayPaymentId }) => {
    if (!gatewayPaymentId) {
        return { status: PAYMENT_STATUS.PENDING, proofId: "", failureReason: "", raw: null };
    }

    const result = await signedRequest("GET", `/checkout/sessions/${encodeURIComponent(gatewayPaymentId)}`, "", orderId);
    const session = result?.data || {};
    const status = mapSessionStatus(session.status);

    return {
        status,
        proofId: session.id || gatewayPaymentId,
        gatewayPaymentId: session.id || gatewayPaymentId,
        amount: reportedAmount(session, status),
        failureReason: failureReasonFor(status, session),
        raw: session,
    };
};

const verifyWebhook = (req) => {
    try {
        const secret = unwrap(process.env.BOUNCE_WEBHOOK_SECRET);
        const header = String(req.headers["x-bouncemoney-signature"] || "").trim();
        if (!secret || !header || !Buffer.isBuffer(req.body)) return false;

        const parts = Object.fromEntries(header.split(",").map((part) => {
            const index = part.indexOf("=");
            if (index === -1) return [part.trim(), ""];
            return [part.slice(0, index).trim(), part.slice(index + 1).trim()];
        }));
        const timestamp = parts.t;
        const provided = parts.v1;
        if (!timestamp || !provided) return false;

        const age = Math.abs(Date.now() / 1000 - Number(timestamp));
        if (!Number.isFinite(age) || age > SIGNATURE_TOLERANCE_SECONDS) return false;

        const expected = crypto
            .createHmac("sha256", secret)
            .update(`${timestamp}.`)
            .update(req.body)
            .digest("base64url");

        const providedBytes = Buffer.from(provided, "base64url");
        const expectedBytes = Buffer.from(expected, "base64url");
        if (providedBytes.length === 0 || providedBytes.length !== expectedBytes.length) return false;
        return crypto.timingSafeEqual(providedBytes, expectedBytes);
    } catch {
        return false;
    }
};

const parseWebhook = (req) => {
    const payload = readJsonBody(req);
    const session = payload?.data || {};
    const status = mapEventType(payload?.type);

    if (session.currency && session.currency !== "USD") {
        console.warn(`[BOUNCE] webhook currency ${session.currency} for ${session.referenceId || "unknown"} is not USD`);
    }

    return {
        orderId: session.referenceId || "",
        status,
        proofId: payload?.id || session.id || "",
        gatewayPaymentId: session.id || "",
        amount: reportedAmount(session, status),
        failureReason: failureReasonFor(status, { ...session, type: payload?.type }),
        raw: payload,
    };
};

const webhookAck = () => ({ received: true });

export const bounceGateway = {
    name: GATEWAYS.BOUNCE,
    label: "BounceMoney",
    isConfigured,
    createSession,
    inquireStatus,
    verifyWebhook,
    parseWebhook,
    webhookAck,
};
