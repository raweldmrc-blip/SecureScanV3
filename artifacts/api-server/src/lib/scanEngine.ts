import https from "https";
import http from "http";
import tls from "tls";
import { db } from "@workspace/db";
import { scansTable, findingsTable, sitesTable } from "@workspace/db";
import { eq } from "drizzle-orm";
import { logger } from "./logger";

interface ScanResult {
  score: number;
  sslScore: number;
  headersScore: number;
  exposureScore: number;
  techScore: number;
  findings: Array<{
    category: string;
    severity: string;
    title: string;
    description: string;
    recommendation: string;
    evidence?: string;
  }>;
}

function normalizeDomain(domain: string): string {
  let d = domain.trim().toLowerCase();
  if (!d.startsWith("http://") && !d.startsWith("https://")) {
    d = "https://" + d;
  }
  return d;
}

async function fetchHeaders(url: string): Promise<Record<string, string>> {
  return new Promise((resolve) => {
    const timeout = setTimeout(() => resolve({}), 10000);
    const req = (url.startsWith("https") ? https : http).request(
      url,
      { method: "HEAD", rejectUnauthorized: false },
      (res) => {
        clearTimeout(timeout);
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (v) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
        }
        resolve(headers);
      }
    );
    req.on("error", () => { clearTimeout(timeout); resolve({}); });
    req.end();
  });
}

async function checkSsl(domain: string): Promise<{ score: number; findings: ScanResult["findings"] }> {
  const findings: ScanResult["findings"] = [];
  let score = 100;

  const host = new URL(normalizeDomain(domain)).hostname;

  return new Promise((resolve) => {
    const timeout = setTimeout(() => {
      findings.push({
        category: "ssl",
        severity: "high",
        title: "SSL/TLS verificação falhou",
        description: "Não foi possível estabelecer conexão SSL com o servidor.",
        recommendation: "Verifique se o servidor suporta HTTPS e tem um certificado válido.",
      });
      score -= 40;
      resolve({ score: Math.max(0, score), findings });
    }, 8000);

    const socket = tls.connect({ host, port: 443, rejectUnauthorized: false, servername: host }, () => {
      clearTimeout(timeout);
      const cert = socket.getPeerCertificate();
      const protocol = socket.getProtocol();
      socket.destroy();

      if (!cert || !cert.valid_to) {
        findings.push({
          category: "ssl",
          severity: "critical",
          title: "Certificado SSL inválido ou ausente",
          description: "O servidor não apresentou um certificado SSL válido.",
          recommendation: "Instale um certificado SSL válido de uma autoridade certificadora confiável (ex: Let's Encrypt).",
        });
        score -= 50;
      } else {
        const expiry = new Date(cert.valid_to);
        const daysLeft = Math.floor((expiry.getTime() - Date.now()) / 86400000);

        if (daysLeft < 0) {
          findings.push({
            category: "ssl",
            severity: "critical",
            title: "Certificado SSL expirado",
            description: `O certificado SSL expirou em ${cert.valid_to}.`,
            recommendation: "Renove o certificado SSL imediatamente.",
            evidence: `Expirou em: ${cert.valid_to}`,
          });
          score -= 50;
        } else if (daysLeft < 14) {
          findings.push({
            category: "ssl",
            severity: "high",
            title: "Certificado SSL expira em breve",
            description: `O certificado SSL expira em ${daysLeft} dias.`,
            recommendation: "Renove o certificado SSL antes que expire.",
            evidence: `Expira em: ${cert.valid_to} (${daysLeft} dias)`,
          });
          score -= 20;
        } else if (daysLeft < 30) {
          findings.push({
            category: "ssl",
            severity: "medium",
            title: "Certificado SSL expira em breve",
            description: `O certificado SSL expira em ${daysLeft} dias.`,
            recommendation: "Programe a renovação do certificado SSL.",
            evidence: `Expira em: ${cert.valid_to} (${daysLeft} dias)`,
          });
          score -= 10;
        }

        if (cert.issuer && cert.subject && JSON.stringify(cert.issuer) === JSON.stringify(cert.subject)) {
          findings.push({
            category: "ssl",
            severity: "high",
            title: "Certificado SSL autoassinado",
            description: "O site usa um certificado SSL autoassinado, que não é reconhecido pelos navegadores.",
            recommendation: "Substitua por um certificado de uma CA confiável (ex: Let's Encrypt, DigiCert).",
            evidence: `Emissor: ${cert.issuer?.CN || "desconhecido"}`,
          });
          score -= 25;
        }
      }

      if (protocol && (protocol.includes("TLSv1 ") || protocol.includes("TLSv1.1"))) {
        findings.push({
          category: "ssl",
          severity: "high",
          title: `Protocolo ${protocol} obsoleto em uso`,
          description: `O servidor suporta ${protocol}, um protocolo com vulnerabilidades conhecidas.`,
          recommendation: "Desative TLS 1.0 e 1.1. Use apenas TLS 1.2 e TLS 1.3.",
          evidence: `Protocolo detectado: ${protocol}`,
        });
        score -= 20;
      }

      resolve({ score: Math.max(0, score), findings });
    });

    socket.on("error", () => {
      clearTimeout(timeout);
      findings.push({
        category: "ssl",
        severity: "critical",
        title: "Site não usa HTTPS",
        description: "O site não tem HTTPS ativo ou o certificado SSL não está configurado.",
        recommendation: "Instale um certificado SSL gratuito via Let's Encrypt e redirecione todo tráfego HTTP para HTTPS.",
      });
      score = 0;
      resolve({ score: 0, findings });
    });
  });
}

async function checkHeaders(headers: Record<string, string>): Promise<{ score: number; findings: ScanResult["findings"] }> {
  const findings: ScanResult["findings"] = [];
  let score = 100;

  const securityHeaders: Array<{ name: string; title: string; description: string; recommendation: string; severity: "medium" | "high" }> = [
    {
      name: "content-security-policy",
      title: "Content-Security-Policy ausente",
      description: "O cabeçalho CSP não está configurado, permitindo ataques XSS e injeção de conteúdo.",
      recommendation: "Adicione o cabeçalho Content-Security-Policy com uma política adequada.",
      severity: "high",
    },
    {
      name: "x-frame-options",
      title: "X-Frame-Options ausente",
      description: "Sem este cabeçalho, o site pode ser incorporado em iframes maliciosos (clickjacking).",
      recommendation: "Adicione 'X-Frame-Options: DENY' ou 'SAMEORIGIN'.",
      severity: "medium",
    },
    {
      name: "x-content-type-options",
      title: "X-Content-Type-Options ausente",
      description: "Permite que navegadores interpretem arquivos com tipo MIME incorreto.",
      recommendation: "Adicione 'X-Content-Type-Options: nosniff'.",
      severity: "medium",
    },
    {
      name: "strict-transport-security",
      title: "Strict-Transport-Security (HSTS) ausente",
      description: "Sem HSTS, usuários podem ser direcionados para versão HTTP insegura do site.",
      recommendation: "Adicione 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
      severity: "medium",
    },
    {
      name: "referrer-policy",
      title: "Referrer-Policy ausente",
      description: "Sem política de referrer, informações sensíveis da URL podem vazar para sites externos.",
      recommendation: "Adicione 'Referrer-Policy: strict-origin-when-cross-origin'.",
      severity: "medium",
    },
  ];

  for (const header of securityHeaders) {
    if (!headers[header.name]) {
      findings.push({
        category: "headers",
        severity: header.severity,
        title: header.title,
        description: header.description,
        recommendation: header.recommendation,
        evidence: `Cabeçalho '${header.name}' não encontrado na resposta`,
      });
      score -= header.severity === "high" ? 20 : 10;
    }
  }

  if (headers["server"] && headers["server"].match(/apache|nginx|iis|php/i)) {
    findings.push({
      category: "permissions",
      severity: "low",
      title: "Informação de servidor exposta",
      description: `O cabeçalho 'Server' revela informações sobre o servidor: ${headers["server"]}`,
      recommendation: "Configure o servidor para não expor a versão e tecnologia utilizadas.",
      evidence: `Server: ${headers["server"]}`,
    });
    score -= 5;
  }

  if (headers["x-powered-by"]) {
    findings.push({
      category: "permissions",
      severity: "low",
      title: "X-Powered-By expõe tecnologia",
      description: `O cabeçalho X-Powered-By revela: ${headers["x-powered-by"]}`,
      recommendation: "Remova ou oculte o cabeçalho X-Powered-By.",
      evidence: `X-Powered-By: ${headers["x-powered-by"]}`,
    });
    score -= 5;
  }

  return { score: Math.max(0, score), findings };
}

async function checkExposure(baseUrl: string): Promise<{ score: number; findings: ScanResult["findings"] }> {
  const findings: ScanResult["findings"] = [];
  let score = 100;

  const sensitiveFiles = [
    { path: "/.env", title: "Arquivo .env exposto", severity: "critical" as const },
    { path: "/.git/config", title: "Repositório Git exposto", severity: "critical" as const },
    { path: "/wp-config.php", title: "wp-config.php acessível", severity: "critical" as const },
    { path: "/phpinfo.php", title: "phpinfo() exposto", severity: "high" as const },
    { path: "/backup.sql", title: "Backup de banco de dados exposto", severity: "critical" as const },
    { path: "/.htaccess", title: "Arquivo .htaccess acessível", severity: "medium" as const },
    { path: "/robots.txt", title: "robots.txt", severity: "info" as const },
  ];

  const checks = sensitiveFiles.map(async (file) => {
    return new Promise<void>((resolve) => {
      const url = baseUrl.replace(/\/$/, "") + file.path;
      const parsed = new URL(url);
      const timeout = setTimeout(() => resolve(), 5000);
      const req = (url.startsWith("https") ? https : http).request(
        { hostname: parsed.hostname, path: parsed.pathname, method: "HEAD", rejectUnauthorized: false },
        (res) => {
          clearTimeout(timeout);
          if (res.statusCode === 200 && file.severity !== "info") {
            findings.push({
              category: "exposure",
              severity: file.severity,
              title: file.title,
              description: `O arquivo ${file.path} está publicamente acessível e pode conter informações sensíveis.`,
              recommendation: `Bloqueie o acesso ao arquivo ${file.path} via configuração do servidor web.`,
              evidence: `${file.path} retornou HTTP ${res.statusCode}`,
            });
            const deductions: Record<string, number> = { critical: 30, high: 20, medium: 10, low: 5 };
            score -= deductions[file.severity] || 0;
          }
          resolve();
        }
      );
      req.on("error", () => { clearTimeout(timeout); resolve(); });
      req.end();
    });
  });

  await Promise.all(checks);
  return { score: Math.max(0, score), findings };
}

function checkTechnology(headers: Record<string, string>): { score: number; findings: ScanResult["findings"] } {
  const findings: ScanResult["findings"] = [];
  let score = 100;

  const techPatterns = [
    { header: "x-powered-by", pattern: /php\/(\d+\.\d+)/i, name: "PHP" },
    { header: "server", pattern: /apache\/(\d+\.\d+)/i, name: "Apache" },
    { header: "server", pattern: /nginx\/(\d+\.\d+)/i, name: "Nginx" },
  ];

  for (const tech of techPatterns) {
    const value = headers[tech.header];
    if (value) {
      const match = value.match(tech.pattern);
      if (match) {
        findings.push({
          category: "technology",
          severity: "medium",
          title: `Versão do ${tech.name} exposta`,
          description: `O servidor revela a versão do ${tech.name} nos cabeçalhos HTTP, facilitando ataques direcionados.`,
          recommendation: `Configure o ${tech.name} para não expor informações de versão.`,
          evidence: `Detectado: ${tech.name} ${match[1]}`,
        });
        score -= 10;
      }
    }
  }

  if (score === 100) {
    findings.push({
      category: "technology",
      severity: "info",
      title: "Tecnologias não identificadas",
      description: "Não foi possível identificar tecnologias desatualizadas através dos cabeçalhos.",
      recommendation: "Continue monitorando regularmente para detectar novas vulnerabilidades.",
    });
  }

  return { score: Math.max(0, score), findings };
}

export async function runScan(scanId: number, siteId: number, domain: string): Promise<void> {
  try {
    await db.update(scansTable).set({ status: "running" }).where(eq(scansTable.id, scanId));

    const baseUrl = normalizeDomain(domain);
    const headers = await fetchHeaders(baseUrl);

    const [sslResult, headersResult, exposureResult] = await Promise.all([
      checkSsl(domain),
      checkHeaders(headers),
      checkExposure(baseUrl),
    ]);

    const techResult = checkTechnology(headers);

    const allFindings = [
      ...sslResult.findings,
      ...headersResult.findings,
      ...exposureResult.findings,
      ...techResult.findings,
    ];

    const overallScore = Math.round(
      (sslResult.score * 0.35 + headersResult.score * 0.30 + exposureResult.score * 0.20 + techResult.score * 0.15)
    );

    if (allFindings.length > 0) {
      await db.insert(findingsTable).values(
        allFindings.map((f) => ({ ...f, scanId }))
      );
    }

    await db.update(scansTable).set({
      status: "completed",
      score: overallScore,
      sslScore: sslResult.score,
      headersScore: headersResult.score,
      exposureScore: exposureResult.score,
      techScore: techResult.score,
      completedAt: new Date(),
    }).where(eq(scansTable.id, scanId));

    await db.update(sitesTable).set({
      latestScore: overallScore,
      lastScannedAt: new Date(),
    }).where(eq(sitesTable.id, siteId));

    logger.info({ scanId, siteId, score: overallScore }, "Scan completed");
  } catch (err) {
    logger.error({ err, scanId }, "Scan failed");
    await db.update(scansTable).set({ status: "failed" }).where(eq(scansTable.id, scanId));
  }
}
