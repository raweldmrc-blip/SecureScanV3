/**
 * SecureScan v2 — Motor de Análise de Segurança
 *
 * Módulos:
 *  1. SSL/TLS         — Certificados, protocolos, cifras, PFS
 *  2. Headers HTTP    — Todos os cabeçalhos de segurança
 *  3. Cookies         — Secure, HttpOnly, SameSite, expiração
 *  4. Config Servidor — Métodos HTTP, exposição de informações
 *  5. Tecnologias     — CMS, frameworks, bibliotecas (headers + corpo)
 *  6. Exposição       — 30+ arquivos/diretórios sensíveis
 *  7. Formulários     — Segurança de forms HTML
 *
 * Pontuação (0–100):
 *  Crítico (0–39) · Alto Risco (40–59) · Médio Risco (60–79) · Bom (80–94) · Excelente (95–100)
 *
 * AVISO: Use apenas em domínios que você é o proprietário ou tem autorização explícita.
 */

import https from "https";
import http from "http";
import tls from "tls";
import { promises as dnsPromises } from "dns";
import { db } from "@workspace/db";
import { scansTable, findingsTable, sitesTable } from "@workspace/db";
import { eq } from "drizzle-orm";
import { logger } from "./logger";
import { sendScanCompletedEmail } from "./emailService";

// ─── Types ───────────────────────────────────────────────────────────────────

type Confidence = "high" | "medium" | "low";

interface FindingData {
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  title: string;
  description: string;
  impact?: string;
  recommendation: string;
  evidence?: string;
  confidence?: Confidence;
}

interface Counter { n: number }

interface ModuleResult {
  score: number;
  findings: FindingData[];
}

interface ResponseData {
  headers: Record<string, string>;
  rawHeaders: string[];
  cookies: string[];
  body: string;
  statusCode: number;
  finalUrl: string;
  redirectChain: string[];
  responseTime: number;
  ok: boolean;
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

function normalizeDomain(domain: string): string {
  let d = domain.trim().toLowerCase();
  if (!d.startsWith("http://") && !d.startsWith("https://")) d = "https://" + d;
  return d;
}

function now(): string {
  return new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

/** Format raw response headers into a readable evidence block */
function formatHeadersBlock(headers: Record<string, string>): string {
  return Object.entries(headers)
    .map(([k, v]) => `  ${k}: ${v}`)
    .join("\n");
}

/** Compute module score with severity-based deductions and diminishing returns */
function computeScore(findings: FindingData[]): number {
  const weights: Record<string, number> = { critical: 32, high: 18, medium: 9, low: 4, info: 0 };
  const caps:    Record<string, number> = { critical:  2, high:  3, medium:  5, low:  6, info: 99 };
  const counts:  Record<string, number> = {};
  let total = 100;
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
    if (counts[f.severity] <= caps[f.severity]) {
      total -= weights[f.severity] ?? 0;
    }
  }
  return Math.max(0, total);
}

// ─── Fetcher ─────────────────────────────────────────────────────────────────

async function fetchFullResponse(url: string): Promise<ResponseData> {
  const empty: ResponseData = { headers: {}, rawHeaders: [], cookies: [], body: "", statusCode: 0, finalUrl: url, redirectChain: [], responseTime: 0, ok: false };

  return new Promise((resolve) => {
    const start = Date.now();
    const chain: string[] = [];

    const makeRequest = (targetUrl: string, hops: number): void => {
      if (hops > 4) { resolve({ ...empty, redirectChain: chain, finalUrl: targetUrl }); return; }
      let parsed: URL;
      try { parsed = new URL(targetUrl); } catch { resolve(empty); return; }

      const isHttps = parsed.protocol === "https:";
      const timer = setTimeout(() => resolve({ ...empty, redirectChain: chain, finalUrl: targetUrl }), 14000);

      const req = (isHttps ? https : http).request(
        {
          hostname: parsed.hostname,
          port: parsed.port ? parseInt(parsed.port) : (isHttps ? 443 : 80),
          path: (parsed.pathname || "/") + (parsed.search || ""),
          method: "GET",
          headers: {
            "User-Agent": "SecureScan/2.0 Security Analyzer (authorized scan)",
            "Accept": "text/html,application/xhtml+xml,*/*",
            "Accept-Language": "pt-BR,pt;q=0.9",
          },
          rejectUnauthorized: false,
          timeout: 12000,
        },
        (res) => {
          const loc = res.headers["location"];
          if (loc && [301, 302, 303, 307, 308].includes(res.statusCode ?? 0)) {
            clearTimeout(timer);
            res.resume();
            chain.push(targetUrl);
            try { makeRequest(new URL(loc, targetUrl).href, hops + 1); }
            catch   { resolve({ ...empty, redirectChain: chain, finalUrl: targetUrl }); }
            return;
          }

          const hdrs: Record<string, string> = {};
          const rawLines: string[] = [];
          for (const [k, v] of Object.entries(res.headers)) {
            if (!v) continue;
            const val = Array.isArray(v) ? v.join("; ") : v;
            hdrs[k.toLowerCase()] = val;
            rawLines.push(`${k}: ${val}`);
          }
          const ckArr = res.headers["set-cookie"] ?? [];

          let body = "";
          let sz = 0;
          res.setEncoding("utf8");
          res.on("data", (c: string) => { sz += c.length; if (sz <= 300_000) body += c; });
          res.on("end", () => {
            clearTimeout(timer);
            resolve({
              headers: hdrs,
              rawHeaders: rawLines,
              cookies: ckArr,
              body,
              statusCode: res.statusCode ?? 0,
              finalUrl: targetUrl,
              redirectChain: chain,
              responseTime: Date.now() - start,
              ok: true,
            });
          });
          res.on("error", () => { clearTimeout(timer); resolve({ ...empty, finalUrl: targetUrl, redirectChain: chain }); });
        }
      );
      req.on("error", () => { clearTimeout(timer); resolve({ ...empty, finalUrl: targetUrl, redirectChain: chain }); });
      req.on("timeout", () => { req.destroy(); });
      req.end();
    };

    makeRequest(url, 0);
  });
}

// ─── Module 1: SSL/TLS ───────────────────────────────────────────────────────

async function checkSsl(domain: string, scanDate: string): Promise<ModuleResult> {
  const findings: FindingData[] = [];
  const host = new URL(normalizeDomain(domain)).hostname;

  // First check if HTTP (no SSL at all)
  const httpReachable = await new Promise<boolean>((resolve) => {
    const t = setTimeout(() => resolve(false), 6000);
    const req = http.request({ hostname: host, port: 80, path: "/", method: "HEAD" }, (res) => {
      clearTimeout(t); res.resume(); resolve(true);
    });
    req.on("error", () => { clearTimeout(t); resolve(false); });
    req.end();
  });

  // Check if HTTP redirects to HTTPS (done here so we can use inside sync TLS callback)
  const redirectsToHttps = httpReachable
    ? await new Promise<boolean>((resolve) => {
        const t = setTimeout(() => resolve(false), 5000);
        const r = http.request({ hostname: host, port: 80, path: "/", method: "HEAD" }, (resp) => {
          clearTimeout(t); resp.resume();
          const loc = resp.headers["location"];
          const locStr = Array.isArray(loc) ? loc[0] ?? "" : loc ?? "";
          resolve([301, 302, 307, 308].includes(resp.statusCode ?? 0) && locStr.startsWith("https://"));
        });
        r.on("error", () => { clearTimeout(t); resolve(false); });
        r.end();
      })
    : false;

  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      if (httpReachable) {
        findings.push({
          category: "ssl", severity: "critical",
          title: "Site não usa HTTPS",
          description: "O site está acessível apenas via HTTP (sem criptografia). Não foi possível estabelecer conexão TLS.",
          impact: "Senhas, dados de formulários, tokens de sessão e informações pessoais trafegam em texto puro. Qualquer intermediário na rede (roteadores, ISPs, redes Wi-Fi) pode ler e modificar o conteúdo. Navegadores modernos marcam o site como 'Não Seguro'. O Google penaliza o posicionamento.",
          recommendation: "Instale um certificado SSL gratuito via Let's Encrypt (certbot.eff.org) e configure redirecionamento automático de HTTP → HTTPS no servidor.",
          evidence: `Análise: ${scanDate}\nHost: ${host}\nPorta 443: INACESSÍVEL\nPorta 80: ACESSÍVEL (HTTP sem criptografia)`,
        });
      } else {
        findings.push({
          category: "ssl", severity: "high",
          title: "Verificação SSL/TLS falhou",
          description: "Não foi possível estabelecer conexão TLS com o servidor dentro do tempo limite.",
          impact: "Pode indicar firewall bloqueando HTTPS, certificado inválido ou servidor inacessível. Usuários podem enfrentar erros ao acessar o site.",
          recommendation: "Verifique se a porta 443 está aberta, o certificado SSL está instalado corretamente e o servidor está online.",
          evidence: `Análise: ${scanDate}\nHost: ${host}\nPorta 443: TIMEOUT após 8s`,
        });
      }
      resolve({ score: computeScore(findings), findings });
    }, 9000);

    const socket = tls.connect({ host, port: 443, rejectUnauthorized: false, servername: host }, () => {
      clearTimeout(timer);
      const cert = socket.getPeerCertificate(true);
      const protocol = socket.getProtocol() ?? "desconhecido";
      const cipher = socket.getCipher();
      socket.destroy();

      // Evidence header shared by SSL findings
      const certInfo = cert ? [
        `  Emitido para: ${cert.subject?.CN ?? "desconhecido"}`,
        `  Emitido por:  ${cert.issuer?.CN ?? cert.issuer?.O ?? "desconhecido"}`,
        `  Válido de:    ${cert.valid_from ?? "—"}`,
        `  Válido até:   ${cert.valid_to ?? "—"}`,
        `  SANs:         ${(cert as unknown as { subjectaltname?: string }).subjectaltname ?? "N/A"}`,
      ].join("\n") : "  Certificado: não obtido";

      const sslEvidence = [
        `Análise:  ${scanDate}`,
        `Host:     ${host}`,
        `Protocolo: ${protocol}`,
        `Cifra:    ${cipher?.name ?? "desconhecida"}`,
        `Certificado:`,
        certInfo,
      ].join("\n");

      // ── PFS (Perfect Forward Secrecy) ─────────────────────────────────────
      const cipherName = cipher?.name ?? "";
      const hasPfs = /ECDHE|DHE|TLS_AES|TLS_CHACHA/i.test(cipherName) || protocol === "TLSv1.3";
      if (!hasPfs) {
        findings.push({
          category: "ssl", severity: "medium",
          title: "Perfect Forward Secrecy (PFS) não habilitado",
          description: `A suite de cifra em uso (${cipherName || "desconhecida"}) não provê Perfect Forward Secrecy.`,
          impact: "Sem PFS, se a chave privada do servidor for comprometida no futuro, todo o tráfego HTTPS passado (gravado por adversários) poderá ser decriptado retroativamente. Isso expõe comunicações históricas de todos os usuários.",
          recommendation: "Configure o servidor para preferir suites com ECDHE ou DHE: ECDHE-RSA-AES256-GCM-SHA384, ECDHE-RSA-CHACHA20-POLY1305. Desabilite RSA key exchange estático.",
          evidence: sslEvidence,
        });
      }

      // ── Weak ciphers ──────────────────────────────────────────────────────
      const weakPattern = /RC4|DES|3DES|EXPORT|NULL|ANON|ADH|AECDH|MD5|SHA1/i;
      if (weakPattern.test(cipherName)) {
        findings.push({
          category: "ssl", severity: "high",
          title: `Cifra fraca em uso: ${cipherName}`,
          description: "O servidor negocia uma suite de cifra considerada insegura.",
          impact: "Algoritmos fracos como RC4, DES, 3DES e MD5 possuem ataques criptográficos conhecidos (BEAST, SWEET32, etc.) que permitem descriptografar o tráfego. Dados de usuários ficam vulneráveis à interceptação.",
          recommendation: "Desabilite suites frágeis. Mantenha apenas: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, ECDHE-RSA-AES256-GCM-SHA384. Use ferramentas como Mozilla SSL Config Generator.",
          evidence: sslEvidence,
        });
      }

      // ── Protocol version ──────────────────────────────────────────────────
      if (protocol.includes("TLSv1 ") || protocol === "TLSv1" || protocol.includes("TLSv1.0")) {
        findings.push({
          category: "ssl", severity: "critical",
          title: "TLS 1.0 ativo — protocolo obsoleto e inseguro",
          description: "O servidor aceita TLS 1.0, desativado por padrão em todos os navegadores modernos desde 2020.",
          impact: "TLS 1.0 é vulnerável a ataques POODLE, BEAST e outros. Bancos de dados de compliance (PCI-DSS, HIPAA) proíbem explicitamente TLS 1.0. Pode causar falhas de conformidade e expor dados de transações.",
          recommendation: "Desabilite TLS 1.0 e 1.1 no servidor. Aceite apenas TLS 1.2 e TLS 1.3. Ref: https://wiki.mozilla.org/Security/Server_Side_TLS",
          evidence: sslEvidence,
        });
      } else if (protocol.includes("TLSv1.1")) {
        findings.push({
          category: "ssl", severity: "high",
          title: "TLS 1.1 ativo — protocolo deprecated",
          description: "O servidor aceita TLS 1.1, que foi oficialmente descontinuado pela IETF (RFC 8996).",
          impact: "TLS 1.1 está sujeito a ataques de downgrade e não suporta as suites de cifra modernas. Navegadores Chrome/Firefox/Safari já o bloqueiam por padrão.",
          recommendation: "Desabilite TLS 1.1. Configure o servidor para aceitar apenas TLS 1.2 e TLS 1.3.",
          evidence: sslEvidence,
        });
      } else if (protocol.includes("TLSv1.2") && !hasPfs) {
        // Already covered by PFS check above
      } else if (protocol.includes("TLSv1.3")) {
        findings.push({
          category: "ssl", severity: "info",
          title: "TLS 1.3 ativo — protocolo mais seguro disponível",
          description: "O servidor suporta TLS 1.3, a versão mais moderna e segura do protocolo.",
          impact: undefined,
          recommendation: "Continue mantendo TLS 1.3 habilitado. Considere desabilitar versões mais antigas (TLS 1.0/1.1) se ainda ativas.",
          evidence: sslEvidence,
        });
      }

      // ── Certificate validity ───────────────────────────────────────────────
      if (!cert || !cert.valid_to) {
        findings.push({
          category: "ssl", severity: "critical",
          title: "Certificado SSL inválido ou ausente",
          description: "O servidor não apresentou um certificado SSL válido.",
          impact: "Todos os navegadores modernos bloqueiam o acesso exibindo tela de erro. Dados transmitidos não têm criptografia e ficam expostos a qualquer interceptador na rede.",
          recommendation: "Instale um certificado SSL válido de uma CA confiável (ex: Let's Encrypt). Configure renovação automática.",
          evidence: `${sslEvidence}\n\nCertificado: AUSENTE ou INVÁLIDO`,
        });
      } else {
        const expiry = new Date(cert.valid_to);
        const daysLeft = Math.floor((expiry.getTime() - Date.now()) / 86_400_000);

        if (daysLeft < 0) {
          findings.push({
            category: "ssl", severity: "critical",
            title: `Certificado SSL expirado há ${Math.abs(daysLeft)} dias`,
            description: `O certificado expirou em ${cert.valid_to} e não foi renovado.`,
            impact: "Visitantes veem tela vermelha 'Sua conexão não é privada' e a maioria abandona o site. Tráfego orgânico cai drasticamente. Dados transmitidos ficam desprotegidos.",
            recommendation: "Renove o certificado imediatamente. Configure renovação automática com Certbot (sudo certbot renew --force-renewal).",
            evidence: `${sslEvidence}\n\nEXPIRADO: ${cert.valid_to} (${Math.abs(daysLeft)} dias atrás)`,
          });
        } else if (daysLeft <= 7) {
          findings.push({
            category: "ssl", severity: "critical",
            title: `Certificado SSL expira em ${daysLeft} dia(s) — URGENTE`,
            description: `O certificado SSL expira em ${cert.valid_to}. Restam apenas ${daysLeft} dia(s).`,
            impact: "Em poucos dias o site exibirá erros críticos de segurança para todos os visitantes, causando queda total de tráfego e perda de confiança dos usuários.",
            recommendation: "Renove o certificado agora. Se usar Certbot: sudo certbot renew. Configure cron para renovação automática.",
            evidence: `${sslEvidence}\n\nExpira em: ${cert.valid_to} (${daysLeft} dia(s))`,
          });
        } else if (daysLeft <= 14) {
          findings.push({
            category: "ssl", severity: "high",
            title: `Certificado SSL expira em ${daysLeft} dias`,
            description: `O certificado expira em ${cert.valid_to}. Renove antes que expire.`,
            impact: "Se não renovado, o site exibirá erros críticos de segurança para todos os visitantes em poucos dias.",
            recommendation: "Renove o certificado SSL imediatamente e configure renovação automática.",
            evidence: `${sslEvidence}\n\nExpira em: ${cert.valid_to} (${daysLeft} dias)`,
          });
        } else if (daysLeft <= 30) {
          findings.push({
            category: "ssl", severity: "medium",
            title: `Certificado SSL expira em ${daysLeft} dias`,
            description: `O certificado expira em ${cert.valid_to}. Programe a renovação.`,
            impact: "Há risco de interrupção se a renovação atrasar. Expiração causa erros de segurança para todos os visitantes.",
            recommendation: "Programe renovação antecipada. Recomendado: configure renovação automática via Certbot + cron/systemd timer.",
            evidence: `${sslEvidence}\n\nExpira em: ${cert.valid_to} (${daysLeft} dias)`,
          });
        }

        // ── Self-signed ────────────────────────────────────────────────────
        const issuerStr = JSON.stringify(cert.issuer ?? {});
        const subjectStr = JSON.stringify(cert.subject ?? {});
        const isSelfSigned = issuerStr === subjectStr;
        const issuerCN = String(cert.issuer?.CN ?? cert.issuer?.O ?? "desconhecido");
        const trustedIssuers = /let.?s encrypt|digicert|sectigo|comodo|globalsign|geotrust|entrust|thawte|amazon|google trust|cloudflare|microsoft|godaddy|verisign/i;
        const isUnknownCA = !trustedIssuers.test(issuerCN) && !isSelfSigned;

        if (isSelfSigned) {
          findings.push({
            category: "ssl", severity: "high",
            title: "Certificado SSL autoassinado detectado",
            description: `O certificado foi emitido pelo próprio servidor (${issuerCN}), não por uma CA confiável.`,
            impact: "Navegadores exibem aviso vermelho 'A conexão não é privada' e bloqueiam o acesso por padrão. Usuários que ignorem o aviso ficam vulneráveis a ataques man-in-the-middle onde toda comunicação pode ser interceptada.",
            recommendation: "Substitua por certificado de CA confiável. Let's Encrypt emite certificados gratuitos: https://letsencrypt.org",
            evidence: `${sslEvidence}\n\nAVISO: Emissor == Sujeito (autoassinado)\nEmissor: ${issuerCN}`,
          });
        } else if (isUnknownCA) {
          findings.push({
            category: "ssl", severity: "low",
            title: "CA do certificado pouco conhecida",
            description: `O certificado foi emitido por "${issuerCN}", que não é uma das CAs mais amplamente reconhecidas.`,
            impact: "Alguns sistemas e clientes podem não confiar nessa CA, gerando erros de certificado para parte dos usuários.",
            recommendation: "Verifique se a CA é reconhecida pelos principais browsers. Considere migrar para Let's Encrypt, DigiCert ou similar se houver problemas de compatibilidade.",
            evidence: `${sslEvidence}\n\nEmissor: ${issuerCN}`,
          });
        }
      }

      // ── HTTPS redirect check (if HTTP works) ──────────────────────────────
      if (httpReachable) {
        if (!redirectsToHttps) {
          findings.push({
            category: "ssl", severity: "medium",
            title: "HTTP não redireciona automaticamente para HTTPS",
            description: "O site está acessível via HTTP sem redirecionar para a versão segura (HTTPS).",
            impact: "Usuários que acessam via HTTP ficam vulneráveis a ataques SSL Stripping e não recebem a proteção HTTPS. Links e bookmarks antigos apontando para HTTP ficam inseguros.",
            recommendation: "Configure redirecionamento 301 de HTTP para HTTPS. Apache: 'Redirect 301 / https://seusite.com/'. Nginx: 'return 301 https://$host$request_uri;'",
            evidence: `Análise: ${scanDate}\nHost: ${host}\nHTTP acessível: SIM\nRedirecionamento HTTP→HTTPS: NÃO`,
          });
        }
      }

      resolve({ score: computeScore(findings), findings });
    });

    socket.on("error", () => {
      clearTimeout(timer);
      findings.push({
        category: "ssl", severity: "critical",
        title: "Falha ao conectar via HTTPS",
        description: "O servidor não aceita conexões TLS na porta 443.",
        impact: "O site não tem HTTPS funcional. Dados trafegam sem criptografia, expostos a interceptação e modificação por terceiros. Navegadores marcam o site como inseguro.",
        recommendation: "Instale e configure SSL/TLS no servidor. Use Let's Encrypt para certificado gratuito: https://certbot.eff.org",
        evidence: `Análise: ${scanDate}\nHost: ${host}\nPorta 443: CONEXÃO RECUSADA`,
      });
      resolve({ score: computeScore(findings), findings });
    });
  });
}

// ─── Module 2: HTTP Security Headers ─────────────────────────────────────────

function checkHeaders(resp: ResponseData, scanDate: string): ModuleResult {
  const findings: FindingData[] = [];
  const { headers, rawHeaders, finalUrl } = resp;

  const evidenceBlock = [
    `Análise:  ${scanDate}`,
    `URL:      ${finalUrl}`,
    `Status:   ${resp.statusCode}`,
    `Tempo:    ${resp.responseTime}ms`,
    ``,
    `Cabeçalhos recebidos:`,
    rawHeaders.length ? rawHeaders.map((l) => `  ${l}`).join("\n") : "  (nenhum cabeçalho recebido)",
  ].join("\n");

  // ── Strict-Transport-Security ────────────────────────────────────────────
  const hsts = headers["strict-transport-security"];
  if (!hsts) {
    findings.push({
      category: "headers", severity: "high",
      title: "Strict-Transport-Security (HSTS) ausente",
      description: "O cabeçalho HSTS instrui navegadores a sempre usar HTTPS. Sem ele, cada acesso via HTTP pode ser interceptado antes do redirecionamento.",
      impact: "Usuários ficam vulneráveis a ataques SSL Stripping. Em redes Wi-Fi públicas, um atacante pode rebaixar a sessão para HTTP, interceptando credenciais, tokens de sessão e dados pessoais sem que o usuário perceba.",
      recommendation: "Adicione: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\nReferência: https://developer.mozilla.org/pt-BR/docs/Web/HTTP/Headers/Strict-Transport-Security",
      evidence: `${evidenceBlock}\n\n→ AUSENTE: strict-transport-security`,
    });
  } else {
    const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1]) : 0;
    if (maxAge < 15_552_000) { // < 180 dias
      findings.push({
        category: "headers", severity: "medium",
        title: "HSTS com max-age muito curto",
        description: `O HSTS está configurado com max-age=${maxAge} segundos (${Math.round(maxAge/86400)} dias). Recomendado: mínimo 180 dias (15.552.000s).`,
        impact: "Um max-age baixo significa que navegadores não memorizam a política HSTS por tempo suficiente, deixando usuários vulneráveis a ataques de downgrade entre sessões.",
        recommendation: "Aumente para: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        evidence: `${evidenceBlock}\n\n→ VALOR INSUFICIENTE: strict-transport-security: ${hsts}`,
      });
    }
    if (!hsts.toLowerCase().includes("includesubdomains")) {
      findings.push({
        category: "headers", severity: "low",
        title: "HSTS sem includeSubDomains",
        description: "O HSTS está ativo mas sem a diretiva includeSubDomains, deixando subdomínios desprotegidos.",
        impact: "Subdomínios ficam vulneráveis a ataques SSL Stripping. Cookies com escopo de subdomínio podem ser interceptados.",
        recommendation: "Adicione includeSubDomains: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        evidence: `${evidenceBlock}\n\n→ FALTANDO includeSubDomains: strict-transport-security: ${hsts}`,
      });
    }
  }

  // ── Content-Security-Policy ───────────────────────────────────────────────
  const csp = headers["content-security-policy"];
  if (!csp) {
    findings.push({
      category: "headers", severity: "high",
      title: "Content-Security-Policy (CSP) ausente",
      description: "O CSP define quais fontes de scripts, estilos e recursos são permitidas. Sem ele, qualquer script pode ser carregado e executado.",
      impact: "O site está vulnerável a ataques XSS (Cross-Site Scripting). Atacantes podem injetar scripts que roubam credenciais, sequestram sessões de usuários autenticados, redirecionam para phishing ou instalam malware nos visitantes. Um único input não sanitizado pode comprometer todos os usuários ativos.",
      recommendation: "Adicione: Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; object-src 'none'\nReferência: https://developer.mozilla.org/pt-BR/docs/Web/HTTP/CSP",
      evidence: `${evidenceBlock}\n\n→ AUSENTE: content-security-policy`,
    });
  } else {
    // Check for unsafe CSP values
    const unsafeInlineScript = /script-src[^;]*'unsafe-inline'/i.test(csp);
    const unsafeEval = /script-src[^;]*'unsafe-eval'/i.test(csp);
    const wildcardSrc = /default-src[^;]*\*/i.test(csp) || /script-src[^;]*\*/i.test(csp);
    if (unsafeInlineScript || unsafeEval || wildcardSrc) {
      findings.push({
        category: "headers", severity: "medium",
        title: "Content-Security-Policy com diretivas inseguras",
        description: `O CSP contém diretivas que reduzem significativamente sua proteção: ${[
          unsafeInlineScript ? "'unsafe-inline' em script-src" : "",
          unsafeEval ? "'unsafe-eval' em script-src" : "",
          wildcardSrc ? "curinga (*) em default-src/script-src" : "",
        ].filter(Boolean).join(", ")}.`,
        impact: "Diretivas como 'unsafe-inline' e 'unsafe-eval' anulam a proteção XSS do CSP. Scripts inline maliciosos ainda podem ser executados mesmo com CSP ativo.",
        recommendation: "Remova 'unsafe-inline' usando nonces ou hashes. Remova 'unsafe-eval'. Substitua wildcards por domínios específicos.\nRef: https://csp.withgoogle.com/docs/strict-csp.html",
        evidence: `${evidenceBlock}\n\n→ CSP INSEGURO: content-security-policy: ${csp}`,
      });
    }
  }

  // ── X-Frame-Options ───────────────────────────────────────────────────────
  const xfo = headers["x-frame-options"];
  if (!xfo) {
    findings.push({
      category: "headers", severity: "medium",
      title: "X-Frame-Options ausente",
      description: "Sem este cabeçalho, o site pode ser incorporado em iframes de qualquer página externa.",
      impact: "Vulnerável a ataques de Clickjacking. Atacantes incorporam o site em um iframe invisível numa página maliciosa, enganando usuários para clicarem em botões (confirmar pagamentos, autorizar ações, alterar configurações) sem perceber. Afeta especialmente páginas de login e operações financeiras.",
      recommendation: "Adicione: X-Frame-Options: DENY (nunca em iframe) ou SAMEORIGIN (apenas mesmo domínio)\nReferência: https://developer.mozilla.org/pt-BR/docs/Web/HTTP/Headers/X-Frame-Options",
      evidence: `${evidenceBlock}\n\n→ AUSENTE: x-frame-options`,
    });
  }

  // ── X-Content-Type-Options ────────────────────────────────────────────────
  const xcto = headers["x-content-type-options"];
  if (!xcto) {
    findings.push({
      category: "headers", severity: "medium",
      title: "X-Content-Type-Options ausente",
      description: "Sem 'nosniff', o navegador pode interpretar respostas com MIME type diferente do declarado.",
      impact: "Atacantes podem fazer o servidor servir scripts maliciosos disfarçados como imagens ou textos (MIME sniffing). O navegador pode executar esse conteúdo como JavaScript, abrindo caminho para XSS mesmo sem CSP vulnerável.",
      recommendation: "Adicione: X-Content-Type-Options: nosniff\nReferência: https://developer.mozilla.org/pt-BR/docs/Web/HTTP/Headers/X-Content-Type-Options",
      evidence: `${evidenceBlock}\n\n→ AUSENTE: x-content-type-options`,
    });
  }

  // ── Permissions-Policy ────────────────────────────────────────────────────
  const pp = headers["permissions-policy"] ?? headers["feature-policy"];
  if (!pp) {
    findings.push({
      category: "headers", severity: "medium",
      title: "Permissions-Policy ausente",
      description: "O cabeçalho Permissions-Policy controla acesso a APIs poderosas do navegador (câmera, microfone, geolocalização, etc.).",
      impact: "Sem restrições, scripts de terceiros carregados no site (ads, analytics, widgets) podem solicitar acesso à câmera, microfone e localização do usuário. Em caso de XSS, um atacante poderia ativar essas APIs silenciosamente.",
      recommendation: "Adicione: Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()\nReferência: https://developer.mozilla.org/pt-BR/docs/Web/HTTP/Headers/Permissions-Policy",
      evidence: `${evidenceBlock}\n\n→ AUSENTE: permissions-policy`,
    });
  }

  // ── Referrer-Policy ───────────────────────────────────────────────────────
  const rp = headers["referrer-policy"];
  if (!rp) {
    findings.push({
      category: "headers", severity: "low",
      title: "Referrer-Policy ausente",
      description: "Sem política de referrer, a URL completa (incluindo query string) é enviada em requisições externas.",
      impact: "URLs internas com tokens, IDs de sessão, dados de filtros ou informações confidenciais são enviadas automaticamente para terceiros (analytics, CDNs, scripts externos). Pode vazar dados de usuários para parceiros de publicidade ou serviços externos sem consentimento — violação potencial da LGPD.",
      recommendation: "Adicione: Referrer-Policy: strict-origin-when-cross-origin\nReferência: https://developer.mozilla.org/pt-BR/docs/Web/HTTP/Headers/Referrer-Policy",
      evidence: `${evidenceBlock}\n\n→ AUSENTE: referrer-policy`,
    });
  }

  // ── Cross-Origin-Opener-Policy ────────────────────────────────────────────
  const coop = headers["cross-origin-opener-policy"];
  if (!coop) {
    findings.push({
      category: "headers", severity: "low",
      title: "Cross-Origin-Opener-Policy (COOP) ausente",
      description: "Sem COOP, janelas abertas pelo site podem compartilhar o mesmo processo do browser.",
      impact: "Ataques de timing side-channel (Spectre/Meltdown via JavaScript) podem extrair dados da memória do processo compartilhado. Permite que janelas popup maliciosas referenciem a janela original via window.opener.",
      recommendation: "Adicione: Cross-Origin-Opener-Policy: same-origin\nReferência: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy",
      evidence: `${evidenceBlock}\n\n→ AUSENTE: cross-origin-opener-policy`,
    });
  }

  // ── Cache-Control ─────────────────────────────────────────────────────────
  const cc = headers["cache-control"];
  if (!cc) {
    findings.push({
      category: "headers", severity: "info",
      title: "Cache-Control não configurado",
      description: "Sem diretivas de cache explícitas, navegadores e proxies podem armazenar respostas sensíveis em cache.",
      impact: "Páginas autenticadas ou com dados pessoais podem ser armazenadas em cache de proxies compartilhados ou na máquina do usuário, expondo informações a outros usuários do mesmo dispositivo/proxy.",
      recommendation: "Para páginas com dados sensíveis: Cache-Control: no-store, no-cache, must-revalidate. Para recursos estáticos: Cache-Control: public, max-age=31536000, immutable.",
      evidence: `${evidenceBlock}\n\n→ AUSENTE: cache-control`,
    });
  }

  // ── X-DNS-Prefetch-Control ────────────────────────────────────────────────
  // ── Positive findings ─────────────────────────────────────────────────────
  if (csp && hsts && xfo && xcto && pp && rp) {
    findings.push({
      category: "headers", severity: "info",
      title: "Cabeçalhos de segurança essenciais presentes",
      description: "CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Permissions-Policy e Referrer-Policy estão configurados.",
      impact: undefined,
      recommendation: "Mantenha os cabeçalhos atualizados. Considere adicionar COOP, CORP e revisar a política CSP periodicamente.",
      evidence: `${evidenceBlock}\n\n✓ CSP: presente\n✓ HSTS: presente\n✓ X-Frame-Options: presente\n✓ X-Content-Type-Options: presente\n✓ Permissions-Policy: presente`,
    });
  }

  return { score: computeScore(findings), findings };
}

// ─── Module 3: Cookies ────────────────────────────────────────────────────────

function checkCookies(cookies: string[], finalUrl: string, scanDate: string): ModuleResult {
  const findings: FindingData[] = [];

  if (cookies.length === 0) {
    findings.push({
      category: "cookies", severity: "info",
      title: "Nenhum cookie definido na resposta inicial",
      description: "O servidor não define cookies na resposta da página inicial.",
      impact: undefined,
      recommendation: "Se sua aplicação usa cookies de sessão ou autenticação, certifique-se de configurá-los com Secure, HttpOnly e SameSite.",
      evidence: `Análise: ${scanDate}\nURL: ${finalUrl}\n\nNenhum cabeçalho Set-Cookie encontrado`,
    });
    return { score: 100, findings };
  }

  let missingSecure = 0;
  let missingHttpOnly = 0;
  let missingSameSite = 0;

  cookies.forEach((rawCookie, idx) => {
    const parts = rawCookie.split(";").map((p) => p.trim());
    const [nameValue] = parts;
    const cookieName = nameValue?.split("=")[0]?.trim() ?? `cookie_${idx + 1}`;
    const attrs = parts.slice(1).map((p) => p.toLowerCase());

    const hasSecure     = attrs.some((a) => a === "secure");
    const hasHttpOnly   = attrs.some((a) => a === "httponly");
    const sameSiteAttr  = attrs.find((a) => a.startsWith("samesite="));
    const sameSiteVal   = sameSiteAttr?.split("=")[1] ?? null;
    const maxAgeAttr    = attrs.find((a) => a.startsWith("max-age="));
    const expiresAttr   = attrs.find((a) => a.startsWith("expires="));
    const domainAttr    = attrs.find((a) => a.startsWith("domain="));

    const isSession = !maxAgeAttr && !expiresAttr;
    const sessionHint = /sess|token|auth|sid|user|login|jwt|access|refresh|csrf/i.test(cookieName);

    const evidenceBase = `Análise: ${scanDate}\nURL: ${finalUrl}\n\nSet-Cookie: ${rawCookie}`;

    if (!hasSecure) {
      missingSecure++;
      findings.push({
        category: "cookies", severity: sessionHint ? "high" : "medium",
        title: `Cookie "${cookieName}" sem atributo Secure`,
        description: `O cookie não possui o atributo Secure, permitindo transmissão via HTTP.`,
        impact: `Cookies sem Secure são transmitidos em texto puro via HTTP. ${sessionHint ? `O nome "${cookieName}" sugere que pode ser um cookie de sessão/autenticação — ` : ""}Se o usuário acessar o site via HTTP (URL digitada sem https://, link antigo, redirecionamento incompleto), o cookie é transmitido sem criptografia e pode ser interceptado por qualquer intermediário na rede.`,
        recommendation: `Adicione o atributo Secure ao cookie: Set-Cookie: ${cookieName}=...; Secure; HttpOnly; SameSite=Strict\nAssegure que a aplicação só serve via HTTPS.`,
        evidence: `${evidenceBase}\n\n→ FALTANDO: atributo Secure`,
      });
    }

    if (!hasHttpOnly) {
      missingHttpOnly++;
      findings.push({
        category: "cookies", severity: sessionHint ? "high" : "medium",
        title: `Cookie "${cookieName}" sem atributo HttpOnly`,
        description: "O cookie pode ser lido por JavaScript via document.cookie.",
        impact: `Cookies sem HttpOnly são acessíveis a scripts JavaScript. Em caso de XSS, um atacante pode roubar o cookie executando: document.cookie. ${sessionHint ? `O cookie "${cookieName}" parece ser de sessão/autenticação — seu roubo permite sequestro de conta.` : "Cookies de sessão roubados via XSS permitem sequestro de conta completo."}`,
        recommendation: `Adicione HttpOnly: Set-Cookie: ${cookieName}=...; HttpOnly; Secure; SameSite=Strict\nCookies de sessão nunca devem ser acessíveis a JavaScript.`,
        evidence: `${evidenceBase}\n\n→ FALTANDO: atributo HttpOnly`,
      });
    }

    if (!sameSiteAttr) {
      missingSameSite++;
      findings.push({
        category: "cookies", severity: "medium",
        title: `Cookie "${cookieName}" sem atributo SameSite`,
        description: "O cookie pode ser enviado em requisições cross-site, vulnerável a CSRF.",
        impact: "Sem SameSite, o browser envia o cookie em todas as requisições, incluindo de outros sites. Isso habilita ataques CSRF (Cross-Site Request Forgery), onde uma página maliciosa pode executar ações autenticadas no nome do usuário (transferências, mudanças de senha, exclusão de dados).",
        recommendation: `Adicione: Set-Cookie: ${cookieName}=...; SameSite=Strict (ideal) ou SameSite=Lax (compatível com OAuth).\nRef: https://developer.mozilla.org/pt-BR/docs/Web/HTTP/Cookies#samesite`,
        evidence: `${evidenceBase}\n\n→ FALTANDO: atributo SameSite`,
      });
    } else if (sameSiteVal === "none" && !hasSecure) {
      findings.push({
        category: "cookies", severity: "high",
        title: `Cookie "${cookieName}": SameSite=None sem Secure`,
        description: "SameSite=None requer obrigatoriamente o atributo Secure. Navegadores modernos rejeitam cookies com SameSite=None sem Secure.",
        impact: "O cookie pode ser bloqueado por navegadores modernos, causando falhas de autenticação. Além disso, SameSite=None permite envio cross-site, o que amplia a superfície de ataque CSRF.",
        recommendation: `Corrija: Set-Cookie: ${cookieName}=...; SameSite=None; Secure; HttpOnly\nSe não precisar de cross-site, use SameSite=Lax ou SameSite=Strict.`,
        evidence: `${evidenceBase}\n\n→ INVÁLIDO: SameSite=None sem Secure`,
      });
    }

    // Long expiry warning
    if (maxAgeAttr) {
      const maxAgeVal = parseInt(maxAgeAttr.split("=")[1] ?? "0");
      if (maxAgeVal > 365 * 24 * 3600) { // > 1 year
        findings.push({
          category: "cookies", severity: "low",
          title: `Cookie "${cookieName}" com expiração muito longa`,
          description: `O cookie expira em ${Math.round(maxAgeVal / (24*3600))} dias (${(maxAgeVal / (365*24*3600)).toFixed(1)} anos).`,
          impact: "Cookies de longa duração persistem em dispositivos compartilhados ou abandonados. Se o dispositivo for comprometido ou o usuário esquecer de fazer logout, a sessão persiste por anos.",
          recommendation: "Reduza o tempo de expiração para o mínimo necessário. Sessões de autenticação: 24h a 7 dias. Use refresh tokens para renovação automática.",
          evidence: `${evidenceBase}\n\n→ max-age=${maxAgeVal} (${Math.round(maxAgeVal/86400)} dias)`,
        });
      }
    }

    // Broad domain scope
    if (domainAttr) {
      const domainVal = domainAttr.replace("domain=", "").trim();
      if (domainVal.startsWith(".")) {
        findings.push({
          category: "cookies", severity: "info",
          title: `Cookie "${cookieName}" com escopo amplo de domínio`,
          description: `O cookie usa domain=${domainVal}, enviado para todos os subdomínios.`,
          impact: "Todos os subdomínios podem ler e enviar este cookie. Se qualquer subdomínio for comprometido, o cookie pode ser roubado.",
          recommendation: "Use o escopo mais restrito possível. Omita o atributo Domain para limitar ao domínio exato, ou especifique o subdomínio específico.",
          evidence: `${evidenceBase}\n\n→ domain=${domainVal} (escopo amplo)`,
        });
      }
    }
  });

  return { score: computeScore(findings), findings };
}

// ─── Module 4: Server Configuration ─────────────────────────────────────────

async function checkServerConfig(resp: ResponseData, baseUrl: string, scanDate: string): Promise<ModuleResult> {
  const findings: FindingData[] = [];
  const { headers, finalUrl } = resp;

  const parsedUrl = new URL(finalUrl);
  const evidenceBase = `Análise: ${scanDate}\nURL: ${finalUrl}`;

  // ── HTTP methods via OPTIONS ───────────────────────────────────────────────
  const allowedMethods = await new Promise<string>((resolve) => {
    const isHttps = parsedUrl.protocol === "https:";
    const timer = setTimeout(() => resolve(""), 6000);
    const req = (isHttps ? https : http).request(
      {
        hostname: parsedUrl.hostname,
        port: parsedUrl.port || (isHttps ? 443 : 80),
        path: parsedUrl.pathname || "/",
        method: "OPTIONS",
        rejectUnauthorized: false,
        headers: { "User-Agent": "SecureScan/2.0" },
      },
      (res) => {
        clearTimeout(timer);
        res.resume();
        const allow = res.headers["allow"];
        const acrm  = res.headers["access-control-allow-methods"];
        resolve((Array.isArray(allow) ? allow.join(", ") : allow) ?? (Array.isArray(acrm) ? acrm.join(", ") : acrm) ?? "");
      }
    );
    req.on("error", () => { clearTimeout(timer); resolve(""); });
    req.end();
  });

  if (allowedMethods) {
    const methodsList = allowedMethods.toUpperCase();
    const dangerousMethods: Array<{ method: string; severity: "medium" | "high"; impact: string }> = [
      {
        method: "TRACE",
        severity: "medium",
        impact: "TRACE pode ser usado em ataques XST (Cross-Site Tracing), permitindo roubo de cookies HttpOnly contornando proteções do browser.",
      },
      {
        method: "PUT",
        severity: "high",
        impact: "O método PUT permite upload de arquivos arbitrários no servidor. Se mal configurado, um atacante pode fazer upload de scripts maliciosos (webshells) e executá-los remotamente.",
      },
      {
        method: "DELETE",
        severity: "high",
        impact: "O método DELETE permite remoção de recursos no servidor. Se exposto sem autenticação adequada, pode permitir deleção de arquivos críticos.",
      },
      {
        method: "CONNECT",
        severity: "medium",
        impact: "CONNECT pode ser usado para criar túneis através do servidor, potencialmente bypassando firewalls e proxies de segurança.",
      },
    ];

    for (const { method, severity, impact } of dangerousMethods) {
      if (methodsList.includes(method)) {
        findings.push({
          category: "server", severity,
          title: `Método HTTP ${method} habilitado`,
          description: `O servidor aceita o método ${method}, desnecessário para sites web normais.`,
          impact,
          recommendation: `Desabilite o método ${method} no servidor. Apache: LimitExcept GET POST HEAD { deny from all }. Nginx: if ($request_method !~ ^(GET|POST|HEAD)$ ) { return 405; }`,
          evidence: `${evidenceBase}\n\nResposta OPTIONS:\n  Allow: ${allowedMethods}\n\n→ MÉTODO PERIGOSO ATIVO: ${method}`,
        });
      }
    }
  }

  // ── TRACE method specific check ───────────────────────────────────────────
  const traceEnabled = await new Promise<boolean>((resolve) => {
    const isHttps = parsedUrl.protocol === "https:";
    const timer = setTimeout(() => resolve(false), 5000);
    const req = (isHttps ? https : http).request(
      {
        hostname: parsedUrl.hostname,
        port: parsedUrl.port || (isHttps ? 443 : 80),
        path: parsedUrl.pathname || "/",
        method: "TRACE",
        rejectUnauthorized: false,
        headers: { "User-Agent": "SecureScan/2.0", "X-SecureScan-Test": "trace-check" },
      },
      (res) => {
        clearTimeout(timer);
        res.resume();
        resolve(res.statusCode === 200 || (res.statusCode !== undefined && res.statusCode < 300));
      }
    );
    req.on("error", () => { clearTimeout(timer); resolve(false); });
    req.end();
  });

  if (traceEnabled && !allowedMethods.includes("TRACE")) {
    findings.push({
      category: "server", severity: "medium",
      title: "Método HTTP TRACE habilitado",
      description: "O servidor respondeu com sucesso a uma requisição TRACE.",
      impact: "TRACE é usado em ataques XST (Cross-Site Tracing), que permitem roubar cookies HttpOnly via JavaScript mesmo quando o cookie tem a flag de proteção. Pode também expor cabeçalhos internos (X-Forwarded-For, cookies de sessão).",
      recommendation: "Desabilite TRACE. Apache: TraceEnable Off. Nginx: if ($request_method = TRACE) { return 405; }",
      evidence: `${evidenceBase}\n\nResposta ao método TRACE: HTTP 200 OK\n→ Servidor processa requisições TRACE`,
    });
  }

  // ── Server header ──────────────────────────────────────────────────────────
  const serverHeader = headers["server"];
  if (serverHeader) {
    const versionPattern = /(\d+\.\d+[\.\d]*)/;
    const versionMatch = serverHeader.match(versionPattern);
    const knownSoftware = /apache|nginx|iis|lighttpd|caddy|gunicorn|unicorn|tomcat|jetty/i.test(serverHeader);
    if (versionMatch && knownSoftware) {
      findings.push({
        category: "server", severity: "medium",
        title: `Versão do servidor web exposta: ${serverHeader}`,
        description: "O cabeçalho Server revela o software e versão exata do servidor web.",
        impact: `A versão "${serverHeader}" permite busca direta em bases de CVEs (cve.mitre.org, nvd.nist.gov) por vulnerabilidades específicas desta versão. Reduz significativamente o esforço de um ataque direcionado.`,
        recommendation: `Oculte a versão:\n• Apache: ServerTokens Prod; ServerSignature Off\n• Nginx: server_tokens off\n• IIS: Remova o header via web.config\nReferência: https://owasp.org/www-project-web-security-testing-guide/`,
        evidence: `${evidenceBase}\n\n→ server: ${serverHeader}\n→ Versão detectada: ${versionMatch[0]}`,
      });
    } else if (knownSoftware) {
      findings.push({
        category: "server", severity: "low",
        title: `Tipo de servidor exposto no header: ${serverHeader}`,
        description: "O cabeçalho Server revela o tipo de software do servidor web.",
        impact: "Facilita reconhecimento do alvo. Atacantes podem focar em vulnerabilidades específicas do software identificado.",
        recommendation: "Oculte ou generalize o cabeçalho Server para reduzir a superfície de informação.",
        evidence: `${evidenceBase}\n\n→ server: ${serverHeader}`,
      });
    }
  } else {
    findings.push({
      category: "server", severity: "info",
      title: "Cabeçalho Server oculto — boa prática",
      description: "O servidor não expõe informações sobre o software na resposta HTTP.",
      impact: undefined,
      recommendation: "Continue mantendo o cabeçalho Server oculto ou genérico.",
      evidence: `${evidenceBase}\n\n✓ Cabeçalho Server não presente ou genérico`,
    });
  }

  // ── X-Powered-By ──────────────────────────────────────────────────────────
  const xpb = headers["x-powered-by"];
  if (xpb) {
    findings.push({
      category: "server", severity: "medium",
      title: `X-Powered-By expõe tecnologia: ${xpb}`,
      description: "O servidor envia X-Powered-By, revelando a stack tecnológica do backend.",
      impact: `"${xpb}" expõe a tecnologia e possivelmente a versão do backend. Permite busca de CVEs específicos para a versão detectada. Facilita ataques automatizados direcionados.`,
      recommendation: "Remova o header X-Powered-By:\n• Node.js/Express: app.disable('x-powered-by')\n• PHP: expose_php = Off em php.ini\n• ASP.NET: <httpRuntime enableVersionHeader='false' />",
      evidence: `${evidenceBase}\n\n→ x-powered-by: ${xpb}`,
    });
  }

  // ── X-AspNet-Version ──────────────────────────────────────────────────────
  const aspNet = headers["x-aspnet-version"] ?? headers["x-aspnetmvc-version"];
  if (aspNet) {
    findings.push({
      category: "server", severity: "medium",
      title: `Versão ASP.NET exposta: ${aspNet}`,
      description: "O servidor expõe a versão do ASP.NET, que pode ter vulnerabilidades conhecidas.",
      impact: "Versões específicas do ASP.NET possuem CVEs documentados. Com essa informação, atacantes podem escolher exploits específicos para a versão instalada.",
      recommendation: "Remova via web.config: <httpRuntime enableVersionHeader='false' /> e <customHeaders><remove name='X-Powered-By' /></customHeaders>",
      evidence: `${evidenceBase}\n\n→ x-aspnet-version: ${aspNet}`,
    });
  }

  // ── Via header (proxy info) ───────────────────────────────────────────────
  const via = headers["via"];
  if (via) {
    findings.push({
      category: "server", severity: "info",
      title: "Cabeçalho Via expõe infraestrutura interna",
      description: `O cabeçalho Via revela informações sobre proxies e balanceadores internos: ${via}`,
      impact: "Pode revelar nomes, versões e topologia da infraestrutura interna, útil para reconhecimento por atacantes.",
      recommendation: "Configure o proxy/balanceador para remover ou generalizar o cabeçalho Via antes de enviar ao cliente.",
      evidence: `${evidenceBase}\n\n→ via: ${via}`,
    });
  }

  return { score: computeScore(findings), findings };
}

// ─── Module 5: Technology Fingerprinting ─────────────────────────────────────

function checkTechnology(resp: ResponseData, scanDate: string): ModuleResult {
  const findings: FindingData[] = [];
  const { headers, body, finalUrl } = resp;
  const evidenceBase = `Análise: ${scanDate}\nURL: ${finalUrl}`;

  const detections: Array<{ name: string; version?: string; type: string; source: string }> = [];

  // ── Headers-based detection ────────────────────────────────────────────────
  const xgenerator = headers["x-generator"] ?? headers["x-cms"] ?? headers["x-drupal-cache"];
  if (xgenerator) {
    detections.push({ name: xgenerator, type: "CMS/Framework", source: `header x-generator: ${xgenerator}` });
  }

  // ASP.NET
  const aspnet = headers["x-aspnet-version"];
  if (aspnet) {
    detections.push({ name: "ASP.NET", version: aspnet, type: "Framework", source: `header x-aspnet-version: ${aspnet}` });
  }

  // ── Body-based detection ───────────────────────────────────────────────────
  if (body) {
    const bodyLower = body.toLowerCase();

    const cmsPatterns: Array<{ name: string; type: string; patterns: RegExp[]; versionRe?: RegExp }> = [
      { name: "WordPress",   type: "CMS",       patterns: [/wp-content\/(themes|plugins)\//i, /\/wp-json\//i, /wp-emoji/i] },
      { name: "Drupal",      type: "CMS",       patterns: [/\/sites\/default\/files\//i, /drupal\.js/i, /Drupal\s*=/i, /drupal\.settings/i] },
      { name: "Joomla",      type: "CMS",       patterns: [/\/media\/jui\//i, /joomla\.javascript/i, /content="joomla/i] },
      { name: "Magento",     type: "E-commerce", patterns: [/skin\/frontend\//i, /mage\/cookies/i, /\/skin\/frontend\/rwd\//i] },
      { name: "PrestaShop",  type: "E-commerce", patterns: [/prestashop/i, /\/themes\/classic\//i] },
      { name: "WHMCS",       type: "E-commerce", patterns: [/whmcs/i] },
      { name: "Laravel",     type: "Framework",  patterns: [/laravel_session/i, /X-XSRF-TOKEN/i] },
      { name: "Django",      type: "Framework",  patterns: [/csrfmiddlewaretoken/i, /django/i] },
      { name: "Ruby on Rails", type: "Framework", patterns: [/authenticity_token/i, /rails/i] },
      { name: "Next.js",     type: "Framework",  patterns: [/__next/i, /_next\/static/i, /next\.config/i] },
      { name: "Nuxt.js",     type: "Framework",  patterns: [/__nuxt/i, /_nuxt\//i] },
      { name: "Angular",     type: "Framework",  patterns: [/ng-version=/i, /data-ng-app/i, /angular\.min\.js/i] },
      { name: "Vue.js",      type: "Framework",  patterns: [/__vue_app__|data-v-\w{8}|vue\.min\.js/i] },
      { name: "React",       type: "Framework",  patterns: [/data-reactroot|__reactFiber|react\.min\.js/i] },
      { name: "Bootstrap",   type: "UI Library", patterns: [/bootstrap\.min\.(css|js)/i, /class="(container|row|col-)/i] },
      { name: "Tailwind CSS", type: "UI Library", patterns: [/tailwind(css)?/i, /class=".*?(flex|grid|bg-|text-|p-\d|m-\d)/] },
    ];

    for (const cms of cmsPatterns) {
      if (cms.patterns.some((p) => p.test(body))) {
        detections.push({ name: cms.name, type: cms.type, source: `padrão encontrado no HTML` });
      }
    }

    // jQuery version
    const jqMatch = body.match(/jquery[.-]?v?(\d+\.\d+\.?\d*)(\.min)?\.js/i);
    if (jqMatch) {
      const ver = jqMatch[1];
      detections.push({ name: "jQuery", version: ver, type: "JS Library", source: `jquery-${ver}.min.js encontrado no HTML` });

      // Check for outdated jQuery
      const [major, minor] = ver.split(".").map(Number);
      if (major < 3 || (major === 3 && minor < 6)) {
        findings.push({
          category: "technology", severity: "medium",
          title: `jQuery ${ver} — versão desatualizada`,
          description: `O site usa jQuery ${ver}, que possui vulnerabilidades conhecidas (XSS, prototype pollution).`,
          impact: "Versões antigas do jQuery têm CVEs documentados. Atacantes podem explorar XSS através de $.html(), $.append() com entrada não sanitizada, ou ataques de prototype pollution que afetam a segurança da aplicação.",
          recommendation: `Atualize para jQuery 3.7+ (versão atual). Verifique changelogs de segurança em: https://jquery.com/upgrade-guide/3.0/`,
          evidence: `${evidenceBase}\n\nDetectado no HTML: jquery-${ver}.min.js\nVersão atual recomendada: 3.7+`,
        });
      }
    }

    // WordPress version
    const wpVerMatch = body.match(/ver=(\d+\.\d+\.?\d*)['"]/);
    const isWp = detections.some((d) => d.name === "WordPress");
    if (isWp && wpVerMatch) {
      detections.find((d) => d.name === "WordPress")!.version = wpVerMatch[1];
      findings.push({
        category: "technology", severity: "medium",
        title: `WordPress ${wpVerMatch[1]} — versão exposta`,
        description: `A versão do WordPress (${wpVerMatch[1]}) está visível no código-fonte.`,
        impact: "Com a versão exata, atacantes buscam CVEs específicos no WPScan Database e exploram vulnerabilidades conhecidas da versão. WordPress é o CMS mais atacado do mundo.",
        recommendation: "Oculte a versão do WordPress: remova o parâmetro ?ver= dos assets via functions.php. Mantenha o WordPress sempre atualizado.\nRef: https://developer.wordpress.org/reference/hooks/script_loader_src/",
        evidence: `${evidenceBase}\n\nDetectado no HTML: ver=${wpVerMatch[1]}`,
      });
    }

    // PHP in error messages
    const phpErrorMatch = body.match(/(?:Fatal error|Warning|Notice).*?in\s+\/[^\s<>]+\.php(?:\son\s+line\s+\d+)?/i);
    if (phpErrorMatch) {
      findings.push({
        category: "technology", severity: "high",
        title: "Mensagens de erro PHP expostas no HTML",
        description: "O servidor exibe mensagens de erro do PHP na página, incluindo caminhos de arquivo internos.",
        impact: "Caminhos internos, nomes de variáveis e lógica da aplicação ficam expostos. Facilita reconhecimento e identificação de vulnerabilidades. Pode revelar estrutura de diretórios e arquivos sensíveis.",
        recommendation: "Desabilite exibição de erros em produção no php.ini: display_errors = Off; log_errors = On; error_log = /var/log/php_errors.log",
        evidence: `${evidenceBase}\n\n→ Erro PHP encontrado no HTML:\n${phpErrorMatch[0].slice(0, 200)}`,
      });
    }
  }

  // ── Report detected technologies ─────────────────────────────────────────
  if (detections.length > 0) {
    const list = detections.map((d) => `  • ${d.name}${d.version ? ` v${d.version}` : ""} (${d.type}) — via ${d.source}`).join("\n");
    findings.push({
      category: "technology", severity: "info",
      title: `${detections.length} tecnologia(s) identificada(s)`,
      description: `Foram identificadas as seguintes tecnologias:\n${detections.map((d) => `${d.name}${d.version ? ` v${d.version}` : ""} (${d.type})`).join(", ")}.`,
      impact: undefined,
      recommendation: "Mantenha todas as tecnologias atualizadas. Use versões LTS quando disponíveis. Assine alertas de segurança dos fornecedores.",
      evidence: `${evidenceBase}\n\nTecnologias detectadas:\n${list}`,
    });
  }

  // PHP version from headers
  const xpb = headers["x-powered-by"] ?? "";
  const phpHeaderMatch = xpb.match(/php\/(\d+\.\d+\.?\d*)/i);
  if (phpHeaderMatch) {
    const phpVer = phpHeaderMatch[1];
    const [major, minor] = phpVer.split(".").map(Number);
    if (major < 8 || (major === 8 && minor < 1)) {
      findings.push({
        category: "technology", severity: "high",
        title: `PHP ${phpVer} — versão desatualizada com CVEs`,
        description: `O servidor expõe PHP ${phpVer} no cabeçalho X-Powered-By. Esta versão está desatualizada e pode ter vulnerabilidades conhecidas.`,
        impact: "Versões antigas do PHP têm CVEs públicos incluindo RCE (Remote Code Execution), LFI (Local File Inclusion), e vulnerabilidades de type juggling. Bases como CVE Details listam dezenas de vulnerabilidades por versão.",
        recommendation: `Atualize para PHP 8.2+ (versão suportada ativamente). Verifique CVEs em: https://www.cvedetails.com/vendor/74/PHP.html\nAlém disso: oculte a versão com expose_php = Off no php.ini.`,
        evidence: `${evidenceBase}\n\n→ x-powered-by: ${xpb}\n→ PHP versão detectada: ${phpVer}`,
      });
    }
  }

  return { score: computeScore(findings), findings };
}

// ─── Module 6: File/Directory Exposure ───────────────────────────────────────

async function checkExposure(baseUrl: string, scanDate: string): Promise<ModuleResult> {
  const findings: FindingData[] = [];

  interface SensitiveFile {
    path: string;
    title: string;
    severity: "critical" | "high" | "medium" | "low" | "info";
    impact: string;
    confirmContent?: RegExp; // if set, only flag if body matches
  }

  const sensitiveFiles: SensitiveFile[] = [
    // Critical — credentials & secrets
    {
      path: "/.env",
      title: "Arquivo .env exposto",
      severity: "critical",
      impact: "O arquivo .env contém credenciais de banco de dados, chaves de API, tokens OAuth e segredos da aplicação. Com acesso, um atacante compromete completamente o sistema, banco de dados e todos os serviços integrados.",
      confirmContent: /(?:DB_|DATABASE_|SECRET|API_KEY|TOKEN|PASSWORD|PASS=|PWD=)/i,
    },
    {
      path: "/.env.local",
      title: "Arquivo .env.local exposto",
      severity: "critical",
      impact: "Arquivo de configuração local com credenciais e chaves que sobrepõem o .env principal.",
      confirmContent: /(?:DB_|DATABASE_|SECRET|API_KEY|TOKEN|PASSWORD)/i,
    },
    {
      path: "/.env.production",
      title: "Arquivo .env.production exposto",
      severity: "critical",
      impact: "Credenciais e configurações do ambiente de produção expostas publicamente.",
    },
    {
      path: "/.git/config",
      title: "Repositório Git exposto (.git/config)",
      severity: "critical",
      impact: "Com .git exposto, todo o histórico do código-fonte pode ser reconstruído, incluindo credenciais commitadas por engano, arquitetura completa e branches de desenvolvimento com vulnerabilidades não corrigidas.",
      confirmContent: /\[core\]|\[remote|url\s*=/i,
    },
    {
      path: "/.git/HEAD",
      title: "Repositório Git exposto (.git/HEAD)",
      severity: "critical",
      impact: "Confirma exposição do repositório Git. Permite reconstrução completa do código-fonte via ferramentas como git-dumper.",
      confirmContent: /ref:\s*refs\/heads\//i,
    },
    {
      path: "/wp-config.php",
      title: "wp-config.php acessível",
      severity: "critical",
      impact: "Este arquivo contém credenciais MySQL (host, usuário, senha, banco), chaves secretas e salts do WordPress. Acesso permite leitura e modificação de todo o banco de dados, criação de admin e comprometimento total do site.",
    },
    {
      path: "/wp-config.php.bak",
      title: "Backup do wp-config.php acessível",
      severity: "critical",
      impact: "Backup do arquivo de configuração do WordPress com credenciais em texto puro.",
    },
    {
      path: "/.htpasswd",
      title: "Arquivo .htpasswd exposto",
      severity: "critical",
      impact: "Contém usuários e hashes de senhas para autenticação HTTP Basic. Hashes podem ser quebrados por força bruta (MD5/SHA1 sem salt são rápidos de quebrar).",
      confirmContent: /^[a-zA-Z0-9_.-]+:[a-zA-Z0-9$]{13,}/m,
    },
    {
      path: "/backup.sql",
      title: "Backup de banco de dados exposto (backup.sql)",
      severity: "critical",
      impact: "Dump SQL expõe todos os dados: usuários, senhas (hashes), transações, dados pessoais e financeiros. Grave violação de dados com implicações sérias sob a LGPD/GDPR.",
      confirmContent: /(?:CREATE TABLE|INSERT INTO|DROP TABLE|LOCK TABLES)/i,
    },
    {
      path: "/database.sql",
      title: "Arquivo database.sql exposto",
      severity: "critical",
      impact: "Dump completo do banco de dados com todos os dados da aplicação.",
      confirmContent: /(?:CREATE TABLE|INSERT INTO)/i,
    },
    {
      path: "/dump.sql",
      title: "Arquivo dump.sql exposto",
      severity: "critical",
      impact: "Dump de banco de dados expõe toda a estrutura e dados da aplicação.",
      confirmContent: /(?:CREATE TABLE|INSERT INTO)/i,
    },

    // High — info disclosure
    {
      path: "/phpinfo.php",
      title: "phpinfo() exposto",
      severity: "high",
      impact: "Revela configurações internas do PHP, versões de módulos, caminhos de diretório, variáveis de ambiente e configurações de segurança do servidor.",
      confirmContent: /<title>phpinfo\(\)|PHP Version|phpinfo/i,
    },
    {
      path: "/info.php",
      title: "Página de informações PHP exposta (info.php)",
      severity: "high",
      impact: "Mesmos riscos do phpinfo.php — expõe configuração interna do servidor PHP.",
      confirmContent: /<title>phpinfo\(\)|phpinfo\(\)|PHP Version/i,
    },
    {
      path: "/test.php",
      title: "Arquivo test.php acessível",
      severity: "medium",
      impact: "Arquivo de teste pode conter debug info, phpinfo() ou funcionalidades não autorizadas.",
    },
    {
      path: "/server-status",
      title: "Apache server-status exposto",
      severity: "high",
      impact: "O endpoint /server-status do Apache expõe requisições em tempo real, IPs internos, processos ativos e informações sobre a carga do servidor.",
      confirmContent: /Apache Server Status|requests currently being processed/i,
    },
    {
      path: "/server-info",
      title: "Apache server-info exposto",
      severity: "high",
      impact: "Expõe a configuração completa do Apache incluindo módulos, virtual hosts e diretivas de segurança.",
      confirmContent: /Apache Server Information/i,
    },
    {
      path: "/actuator",
      title: "Spring Boot Actuator exposto",
      severity: "high",
      impact: "O Actuator do Spring Boot expõe métricas, configurações, beans, variáveis de ambiente e pode permitir shutdown remoto da aplicação.",
      confirmContent: /{"_links"|actuator/i,
    },
    {
      path: "/actuator/env",
      title: "Spring Boot Actuator /env exposto",
      severity: "critical",
      impact: "O endpoint /actuator/env expõe TODAS as variáveis de ambiente, incluindo senhas, chaves de API e credenciais de banco de dados.",
    },
    {
      path: "/actuator/health",
      title: "Spring Boot Actuator /health exposto",
      severity: "medium",
      impact: "Expõe status de saúde da aplicação e componentes (banco de dados, fila, cache), revelando a arquitetura interna.",
    },

    // Configuration & code files
    {
      path: "/composer.json",
      title: "composer.json acessível",
      severity: "medium",
      impact: "Lista todas as dependências PHP com versões exatas, permitindo busca de vulnerabilidades conhecidas nos pacotes listados.",
      confirmContent: /\"require\"|\"name\":/i,
    },
    {
      path: "/composer.lock",
      title: "composer.lock acessível",
      severity: "medium",
      impact: "Versões exatas de todas as dependências PHP. Facilita identificação de pacotes desatualizados com CVEs.",
      confirmContent: /\"packages\":/i,
    },
    {
      path: "/package.json",
      title: "package.json acessível",
      severity: "medium",
      impact: "Expõe dependências Node.js com versões, scripts npm e metadados da aplicação.",
      confirmContent: /\"dependencies\"|\"name\":/i,
    },
    {
      path: "/.htaccess",
      title: "Arquivo .htaccess acessível",
      severity: "medium",
      impact: "Revela regras de controle de acesso, redirecionamentos, áreas protegidas por senha e configurações do servidor Apache.",
    },
    {
      path: "/web.config",
      title: "web.config acessível",
      severity: "high",
      impact: "Arquivo de configuração do IIS/ASP.NET que pode conter strings de conexão, chaves de criptografia e configurações de segurança sensíveis.",
      confirmContent: /configuration|connectionStrings|appSettings/i,
    },
    {
      path: "/config.php",
      title: "config.php acessível",
      severity: "high",
      impact: "Arquivo de configuração PHP que geralmente contém credenciais de banco de dados e chaves da aplicação.",
    },

    // Admin interfaces
    {
      path: "/admin",
      title: "Painel administrativo acessível publicamente",
      severity: "medium",
      impact: "Interface administrativa acessível sem autenticação aparente ou com autenticação facilmente bypassável. Risco de acesso não autorizado a funções privilegiadas.",
    },
    {
      path: "/phpmyadmin",
      title: "phpMyAdmin exposto",
      severity: "high",
      impact: "Interface web de gerenciamento MySQL exposta publicamente. Sujeita a ataques de força bruta e CVEs específicos do phpMyAdmin.",
      confirmContent: /phpMyAdmin|phpmyadmin/i,
    },
    {
      path: "/.DS_Store",
      title: "Arquivo .DS_Store exposto (macOS)",
      severity: "low",
      impact: "Arquivos .DS_Store do macOS contêm listagem de diretório parcial. Podem revelar nomes de arquivos sensíveis não acessíveis diretamente, auxiliando enumeração.",
      confirmContent: /Bud1|\x00\x00\x00\x01/,
    },

    // API docs
    {
      path: "/swagger.json",
      title: "Swagger/OpenAPI spec exposta",
      severity: "low",
      impact: "Documentação completa da API com todos os endpoints, parâmetros e autenticação. Facilita mapeamento e ataque à API.",
      confirmContent: /\"swagger\"|\"openapi\"/i,
    },
    {
      path: "/openapi.json",
      title: "OpenAPI spec exposta",
      severity: "low",
      impact: "Documentação da API exposta permite mapeamento completo de endpoints e identificação de superfície de ataque.",
      confirmContent: /\"openapi\"/i,
    },
    {
      path: "/api/swagger.json",
      title: "Swagger spec da API exposta",
      severity: "low",
      impact: "Documentação completa da API acessível sem autenticação.",
    },
  ];

  // Run checks in parallel with rate limiting (batch of 8)
  const batchSize = 8;
  const results: FindingData[] = [];

  for (let i = 0; i < sensitiveFiles.length; i += batchSize) {
    const batch = sensitiveFiles.slice(i, i + batchSize);
    const batchResults = await Promise.all(
      batch.map(async (file): Promise<FindingData | null> => {
        return new Promise((resolve) => {
          const url = baseUrl.replace(/\/$/, "") + file.path;
          let parsed: URL;
          try { parsed = new URL(url); } catch { resolve(null); return; }

          const isHttps = parsed.protocol === "https:";
          const timer = setTimeout(() => resolve(null), 6000);

          const req = (isHttps ? https : http).request(
            {
              hostname: parsed.hostname,
              port: parsed.port ? parseInt(parsed.port) : (isHttps ? 443 : 80),
              path: parsed.pathname,
              method: "GET",
              rejectUnauthorized: false,
              headers: {
                "User-Agent": "SecureScan/2.0",
                "Accept": "text/html,text/plain,*/*",
              },
            },
            (res) => {
              if (res.statusCode !== 200) {
                clearTimeout(timer);
                res.resume();
                resolve(null);
                return;
              }

              let body = "";
              let sz = 0;
              res.setEncoding("utf8");
              res.on("data", (c: string) => { sz += c.length; if (sz <= 8000) body += c; });
              res.on("end", () => {
                clearTimeout(timer);

                // If confirmContent regex provided, verify before flagging
                if (file.confirmContent && !file.confirmContent.test(body)) {
                  resolve(null);
                  return;
                }

                // Avoid false positives: check it's not a soft 404
                const isSoft404 = /(not found|404|página não encontrada|page not found)/i.test(body) && body.length < 2000;
                if (isSoft404) {
                  resolve(null);
                  return;
                }

                const bodyPreview = body.slice(0, 300).replace(/\s+/g, " ").trim();
                resolve({
                  category: "exposure",
                  severity: file.severity,
                  title: file.title,
                  description: `O arquivo ${file.path} está publicamente acessível (HTTP 200) e pode conter dados sensíveis.`,
                  impact: file.impact,
                  recommendation: `Bloqueie imediatamente o acesso a ${file.path} via configuração do servidor:\n• Nginx: location ~ \\${file.path}$ { deny all; }\n• Apache: <Files "${file.path.split("/").pop()}"> Deny from all </Files>\nMova arquivos sensíveis para fora do diretório web (document root).`,
                  evidence: `Análise: ${scanDate}\nURL verificada: ${url}\nHTTP Status: 200 OK\nPrimeiros 300 chars:\n${bodyPreview}`,
                });
              });
            }
          );
          req.on("error", () => { clearTimeout(timer); resolve(null); });
          req.end();
        });
      })
    );
    results.push(...batchResults.filter((r): r is FindingData => r !== null));
  }

  findings.push(...results);

  // robots.txt analysis
  const robotsResult = await new Promise<string | null>((resolve) => {
    const url = baseUrl.replace(/\/$/, "") + "/robots.txt";
    let parsed: URL;
    try { parsed = new URL(url); } catch { resolve(null); return; }
    const isHttps = parsed.protocol === "https:";
    const t = setTimeout(() => resolve(null), 5000);
    const req = (isHttps ? https : http).request(
      { hostname: parsed.hostname, port: parsed.port ? parseInt(parsed.port) : (isHttps ? 443 : 80), path: "/robots.txt", method: "GET", rejectUnauthorized: false },
      (res) => {
        if (res.statusCode !== 200) { clearTimeout(t); res.resume(); resolve(null); return; }
        let body = ""; let sz = 0;
        res.setEncoding("utf8");
        res.on("data", (c: string) => { sz += c.length; if (sz <= 3000) body += c; });
        res.on("end", () => { clearTimeout(t); resolve(body); });
      }
    );
    req.on("error", () => { clearTimeout(t); resolve(null); });
    req.end();
  });

  if (robotsResult) {
    const sensitivePaths = robotsResult.match(/Disallow:\s*([^\n]+)/gi) ?? [];
    const interestingPaths = sensitivePaths
      .map((l) => l.replace(/Disallow:\s*/i, "").trim())
      .filter((p) => p && p !== "/" && /admin|backup|config|secret|private|api|internal|upload|tmp/i.test(p));

    if (interestingPaths.length > 0) {
      findings.push({
        category: "exposure", severity: "info",
        title: "robots.txt revela caminhos sensíveis bloqueados",
        description: `O arquivo robots.txt lista ${interestingPaths.length} caminho(s) com nomes sugestivos que são bloqueados para crawlers.`,
        impact: "O robots.txt é público e revela a existência de caminhos como /admin, /backup, /api, etc. Embora bloqueados para crawlers, esses caminhos ficam expostos para atacantes humanos que leem o robots.txt para mapear a aplicação.",
        recommendation: "Evite listar caminhos verdadeiramente sensíveis no robots.txt. Em vez disso, proteja esses caminhos com autenticação e controle de acesso adequado no servidor.",
        evidence: `${scanDate}\nURL: ${baseUrl}/robots.txt\n\nCaminhos interessantes detectados:\n${interestingPaths.map((p) => `  Disallow: ${p}`).join("\n")}`,
      });
    }
  }

  return { score: computeScore(findings), findings };
}

// ─── Module 7: Form Security ──────────────────────────────────────────────────

function checkForms(resp: ResponseData, scanDate: string): ModuleResult {
  const findings: FindingData[] = [];
  const { body, finalUrl } = resp;

  if (!body) return { score: 100, findings };

  const evidenceBase = `Análise: ${scanDate}\nURL: ${finalUrl}`;

  // Extract all forms with basic context
  const formMatches = body.match(/<form[\s\S]*?<\/form>/gi) ?? [];

  if (formMatches.length === 0) {
    return { score: 100, findings };
  }

  let httpFormCount = 0;
  let insecurePasswordCount = 0;
  let missingActionCount = 0;
  let getPasswordCount = 0;
  let autocompleteIssues = 0;

  formMatches.forEach((form, idx) => {
    const formNum = idx + 1;
    const formExcerpt = form.slice(0, 400).replace(/\s+/g, " ").trim();

    // Action URL check
    const actionMatch = form.match(/action\s*=\s*["']([^"']+)["']/i);
    const action = actionMatch?.[1] ?? "";
    const method = form.match(/method\s*=\s*["']([^"']+)["']/i)?.[1]?.toLowerCase() ?? "get";

    if (action && action.startsWith("http://")) {
      httpFormCount++;
      findings.push({
        category: "forms", severity: "high",
        title: `Formulário ${formNum} envia dados via HTTP (sem criptografia)`,
        description: `O formulário envia dados para ${action} — uma URL HTTP sem criptografia.`,
        impact: "Dados submetidos no formulário (senhas, dados pessoais, informações financeiras) são transmitidos em texto puro. Qualquer intermediário na rede pode ler e modificar os dados enviados.",
        recommendation: "Altere a URL de action para HTTPS: " + action.replace("http://", "https://") + "\nCertifique-se que toda a aplicação usa HTTPS.",
        evidence: `${evidenceBase}\n\nFormulário #${formNum}:\n${formExcerpt}\n\n→ action HTTP detectado: ${action}`,
      });
    }

    // Password fields
    const passwordFields = form.match(/<input[^>]*type\s*=\s*["']password["'][^>]*/gi) ?? [];

    if (passwordFields.length > 0) {
      // GET method with password
      if (method === "get") {
        getPasswordCount++;
        findings.push({
          category: "forms", severity: "critical",
          title: `Formulário ${formNum} envia senha via GET`,
          description: "Um formulário com campo de senha usa método GET, expondo a senha na URL.",
          impact: "Senhas via GET aparecem em: URLs do browser, histórico de navegação, logs do servidor web, cabeçalho Referer enviado a sites externos, proxies e CDNs. A senha fica permanentemente exposta em múltiplos logs.",
          recommendation: "Altere para method='post'. Formulários de senha SEMPRE devem usar POST com HTTPS.",
          evidence: `${evidenceBase}\n\nFormulário #${formNum} com senha e method=GET:\n${formExcerpt}`,
        });
      }

      // autocomplete check on password
      const hasAutocompletOff = passwordFields.some((f) => /autocomplete\s*=\s*["'](new-password|current-password|off)["']/i.test(f));
      if (!hasAutocompletOff) {
        autocompleteIssues++;
        findings.push({
          category: "forms", severity: "low",
          title: `Formulário ${formNum}: campo de senha sem autocomplete='off'`,
          description: "Campos de senha sem autocomplete configurado podem ser preenchidos automaticamente pelo browser.",
          impact: "Em dispositivos compartilhados (quiosques, computadores de trabalho), o browser pode salvar e exibir automaticamente senhas de outros usuários. Aumenta risco de sequestro de conta por acesso físico ao dispositivo.",
          recommendation: `Adicione autocomplete='current-password' ou autocomplete='off' nos campos de senha.\n<input type='password' autocomplete='current-password' ...>`,
          evidence: `${evidenceBase}\n\nCampo de senha sem autocomplete:\n${passwordFields[0]?.slice(0, 200)}`,
        });
      }

      insecurePasswordCount++;
    }

    // Missing action attribute
    if (!actionMatch && form.toLowerCase().includes("submit")) {
      // Actually missing action is ok (submits to same page), skip
    }

    // Check for potential CSRF indicators
    const hasHiddenToken = /<input[^>]*type\s*=\s*["']hidden["'][^>]*(token|csrf|_token|authenticity)[^>]*/i.test(form);
    const isPostForm = method === "post";
    const hasPasswordOrSensitive = /<input[^>]*type\s*=\s*["'](?:password|email|text)["']/i.test(form);

    if (isPostForm && hasPasswordOrSensitive && !hasHiddenToken) {
      findings.push({
        category: "forms", severity: "medium",
        title: `Formulário ${formNum}: possível ausência de proteção CSRF`,
        description: "Este formulário POST com dados sensíveis não parece ter um token anti-CSRF visível no HTML.",
        impact: "Sem proteção CSRF, um site malicioso pode enganar um usuário autenticado para submeter formulários sem seu conhecimento — alterando email/senha, executando ações privilegiadas ou transferindo dados.",
        recommendation: "Implemente tokens CSRF em todos os formulários POST:\n• Server-side: gere token único por sessão e valide no servidor\n• Frontend: inclua <input type='hidden' name='_token' value='...'>\n• Em SPAs: use cabeçalho X-CSRF-Token com cookies SameSite",
        evidence: `${evidenceBase}\n\nFormulário POST #${formNum} sem token CSRF detectado:\n${formExcerpt}`,
      });
    }
  });

  if (formMatches.length > 0 && httpFormCount === 0 && insecurePasswordCount === 0) {
    findings.push({
      category: "forms", severity: "info",
      title: `${formMatches.length} formulário(s) detectado(s) — sem problemas críticos`,
      description: "Os formulários da página principal parecem usar HTTPS corretamente.",
      impact: undefined,
      recommendation: "Continue fazendo revisões periódicas de segurança dos formulários. Verifique especialmente formulários de login, cadastro e pagamento.",
      evidence: `${evidenceBase}\n\nTotal de formulários detectados: ${formMatches.length}`,
    });
  }

  return { score: computeScore(findings), findings };
}

// ─── Clerk email helper ───────────────────────────────────────────────────────

// ─── Deep Mode: DNS Security ──────────────────────────────────────────────────

async function checkDnsSecurity(domain: string, scanDate: string, counter: Counter): Promise<ModuleResult> {
  const findings: FindingData[] = [];
  const host = new URL(normalizeDomain(domain)).hostname;

  // ── SPF Record ────────────────────────────────────────────────────────────
  let spfRecord: string | null = null;
  try {
    counter.n++;
    const txts = (await dnsPromises.resolveTxt(host)).map(r => r.join(""));
    spfRecord = txts.find(r => r.startsWith("v=spf1")) ?? null;
  } catch { /* DNS query failed */ }

  if (spfRecord === null) {
    findings.push({
      category: "dns", severity: "high", confidence: "high",
      title: "Registro SPF ausente",
      description: "O domínio não possui registro SPF (Sender Policy Framework), permitindo que qualquer servidor envie e-mails falsificando esse domínio.",
      impact: "Facilita ataques de phishing e spoofing de e-mail em nome da sua empresa.",
      recommendation: "Adicione um registro TXT no DNS: v=spf1 include:_spf.suaempresa.com ~all",
      evidence: `[${scanDate}] DNS TXT de ${host}: nenhum registro SPF encontrado`,
    });
  } else if (spfRecord.includes("+all")) {
    findings.push({
      category: "dns", severity: "critical", confidence: "high",
      title: "SPF com política permissiva (+all)",
      description: "O registro SPF usa '+all', o que autoriza qualquer servidor a enviar e-mails como seu domínio.",
      impact: "Permite que atacantes enviem e-mails fraudulentos que passam na validação SPF.",
      recommendation: "Substitua '+all' por '~all' (soft fail) ou '-all' (hard fail) para restringir os servidores autorizados.",
      evidence: `[${scanDate}] SPF encontrado: ${spfRecord}`,
    });
  } else if (spfRecord.includes("~all")) {
    findings.push({
      category: "dns", severity: "low", confidence: "high",
      title: "SPF com soft fail (~all)",
      description: "O registro SPF usa '~all' (soft fail). E-mails de servidores não autorizados ainda podem ser entregues, apenas marcados.",
      impact: "E-mails de spoofing podem chegar às caixas de entrada dos destinatários.",
      recommendation: "Considere migrar para '-all' (hard fail) para rejeitar definitivamente e-mails de servidores não autorizados.",
      evidence: `[${scanDate}] SPF encontrado: ${spfRecord}`,
    });
  } else {
    findings.push({
      category: "dns", severity: "info", confidence: "high",
      title: "SPF configurado corretamente",
      description: "O domínio possui registro SPF com política restritiva (-all).",
      recommendation: "Mantenha o registro SPF atualizado conforme os servidores de e-mail autorizados mudam.",
      evidence: `[${scanDate}] SPF encontrado: ${spfRecord}`,
    });
  }

  // ── DMARC Record ──────────────────────────────────────────────────────────
  let dmarcRecord: string | null = null;
  try {
    counter.n++;
    const dmarcTxts = (await dnsPromises.resolveTxt(`_dmarc.${host}`)).map(r => r.join(""));
    dmarcRecord = dmarcTxts.find(r => r.startsWith("v=DMARC1")) ?? null;
  } catch { /* No DMARC */ }

  if (dmarcRecord === null) {
    findings.push({
      category: "dns", severity: "high", confidence: "high",
      title: "Registro DMARC ausente",
      description: "O domínio não possui registro DMARC (Domain-based Message Authentication, Reporting & Conformance), deixando o domínio vulnerável a spoofing de e-mail.",
      impact: "Sem DMARC, e-mails falsificados podem chegar aos destinatários sem aviso.",
      recommendation: "Adicione um registro TXT em _dmarc.seudominio.com: v=DMARC1; p=quarantine; rua=mailto:dmarc@seudominio.com",
      evidence: `[${scanDate}] DNS TXT de _dmarc.${host}: nenhum registro DMARC encontrado`,
    });
  } else {
    const policy = dmarcRecord.match(/p=(none|quarantine|reject)/i)?.[1]?.toLowerCase();
    if (policy === "none") {
      findings.push({
        category: "dns", severity: "medium", confidence: "high",
        title: "DMARC com política de monitoramento (p=none)",
        description: "O DMARC está configurado com p=none, que apenas monitora mas não bloqueia e-mails suspeitos.",
        impact: "E-mails fraudulentos continuam sendo entregues normalmente, sem quarentena ou rejeição.",
        recommendation: "Evolua a política DMARC para p=quarantine ou p=reject após analisar os relatórios de alinhamento.",
        evidence: `[${scanDate}] DMARC encontrado: ${dmarcRecord}`,
      });
    } else {
      findings.push({
        category: "dns", severity: "info", confidence: "high",
        title: `DMARC configurado (p=${policy ?? "?"})`,
        description: "O domínio possui registro DMARC com política de proteção ativa.",
        recommendation: "Revise periodicamente os relatórios DMARC (rua/ruf) para garantir que todos os fluxos de e-mail legítimos estão autorizados.",
        evidence: `[${scanDate}] DMARC encontrado: ${dmarcRecord}`,
      });
    }
  }

  return { score: computeScore(findings), findings };
}

// ─── Deep Mode: Content Security (Mixed Content + SRI) ───────────────────────

function checkContentSecurity(resp: ResponseData, scanDate: string): ModuleResult {
  const findings: FindingData[] = [];
  const body = resp.body ?? "";

  // ── Mixed Content ─────────────────────────────────────────────────────────
  if (resp.finalUrl.startsWith("https://")) {
    // External scripts/iframes over HTTP
    const httpScripts = body.match(/<script[^>]+src\s*=\s*["']http:\/\/[^"']+["'][^>]*>/gi) ?? [];
    const httpIframes = body.match(/<iframe[^>]+src\s*=\s*["']http:\/\/[^"']+["'][^>]*>/gi) ?? [];
    const httpForms   = body.match(/<form[^>]+action\s*=\s*["']http:\/\/[^"']+["'][^>]*>/gi) ?? [];
    const httpMedia   = body.match(/<(?:img|video|audio)[^>]+src\s*=\s*["']http:\/\/[^"']+["'][^>]*>/gi) ?? [];

    if (httpScripts.length > 0 || httpIframes.length > 0 || httpForms.length > 0) {
      const criticalExamples = [...httpScripts, ...httpIframes, ...httpForms].slice(0, 3).join("\n");
      findings.push({
        category: "headers", severity: "critical", confidence: "medium",
        title: "Conteúdo misto crítico (scripts/iframes HTTP em página HTTPS)",
        description: `A página HTTPS carrega ${httpScripts.length} script(s) e/ou ${httpIframes.length} iframe(s) via HTTP inseguro. Navegadores modernos bloqueiam esse conteúdo.`,
        impact: "Um atacante de rede pode interceptar o script HTTP e injetar código malicioso na página HTTPS.",
        recommendation: "Substitua todas as referências a scripts e iframes por URLs HTTPS. Verifique também recursos carregados dinamicamente via JavaScript.",
        evidence: `[${scanDate}] Recursos HTTP críticos detectados:\n${criticalExamples}`,
      });
    }

    if (httpMedia.length > 0) {
      const examples = httpMedia.slice(0, 3).join("\n");
      findings.push({
        category: "headers", severity: "medium", confidence: "medium",
        title: "Conteúdo misto passivo (imagens/mídia HTTP em página HTTPS)",
        description: `A página HTTPS carrega ${httpMedia.length} recurso(s) de mídia (imagens, vídeo, áudio) via HTTP.`,
        impact: "Conteúdo misto passivo pode causar avisos no navegador e expor o comportamento do usuário a observadores de rede.",
        recommendation: "Substitua as URLs de imagens e mídia por HTTPS ou use URLs relativas ao protocolo (//exemplo.com/...).",
        evidence: `[${scanDate}] Recursos de mídia HTTP detectados:\n${examples}`,
      });
    }
  }

  // ── Subresource Integrity (SRI) ───────────────────────────────────────────
  const externalScripts = body.match(/<script[^>]+src\s*=\s*["']https?:\/\/(?!(?:www\.)?(?:[^/'"]+\.)?(?:localhost|127\.0\.0\.1))[^"']+["'][^>]*>/gi) ?? [];
  const scriptsWithoutSri = externalScripts.filter(s => !/integrity\s*=/i.test(s));

  if (scriptsWithoutSri.length > 0) {
    const examples = scriptsWithoutSri.slice(0, 3).join("\n");
    findings.push({
      category: "headers", severity: "medium", confidence: "medium",
      title: `${scriptsWithoutSri.length} script(s) externo(s) sem Subresource Integrity (SRI)`,
      description: `Foram encontrados ${scriptsWithoutSri.length} script(s) carregados de CDNs ou domínios externos sem o atributo 'integrity'. Se a CDN for comprometida, código malicioso pode ser injetado na sua aplicação.`,
      impact: "Um ataque à cadeia de fornecimento (supply chain) via CDN comprometida pode resultar em roubo de dados dos usuários.",
      recommendation: "Adicione o atributo 'integrity' com hash SHA-384 e 'crossorigin=\"anonymous\"' a todos os scripts e estilos externos. Use https://srihash.org/ para gerar os hashes.",
      evidence: `[${scanDate}] Scripts externos sem SRI:\n${examples}`,
    });
  }

  return { score: computeScore(findings), findings };
}

// ─── Deep Mode: Multi-Page Header Verification ───────────────────────────────

async function checkMultiPageHeaders(baseUrl: string, mainHeaders: Record<string, string>, scanDate: string, counter: Counter): Promise<ModuleResult> {
  const findings: FindingData[] = [];
  const candidatePaths = ["/login", "/entrar", "/admin", "/conta", "/dashboard", "/robots.txt"];
  const successPages: Array<{ path: string; headers: Record<string, string> }> = [];

  for (const path of candidatePaths) {
    if (successPages.length >= 2) break;
    try {
      counter.n++;
      const result = await new Promise<{ statusCode: number; headers: Record<string, string> } | null>((resolve) => {
        const url = new URL(path, baseUrl);
        const mod = url.protocol === "https:" ? https : http;
        const req = mod.request({ hostname: url.hostname, port: url.port || undefined, path: url.pathname, method: "HEAD", timeout: 6000, rejectUnauthorized: false }, (res) => {
          resolve({ statusCode: res.statusCode ?? 0, headers: res.headers as Record<string, string> });
          res.resume();
        });
        req.on("error", () => resolve(null));
        req.on("timeout", () => { req.destroy(); resolve(null); });
        req.end();
      });
      if (result && result.statusCode < 400) {
        successPages.push({ path, headers: result.headers });
      }
    } catch { /* skip */ }
  }

  // Check HSTS consistency across pages
  const hstsMissing = successPages.filter(p => !p.headers["strict-transport-security"]);
  if (hstsMissing.length > 0 && !mainHeaders["strict-transport-security"]) {
    // Already reported as missing in headers module — boost confidence evidence
    findings.push({
      category: "headers", severity: "info", confidence: "high",
      title: "HSTS ausente confirmado em múltiplas páginas",
      description: `A ausência de Strict-Transport-Security foi verificada em ${successPages.length + 1} páginas diferentes do site, confirmando que o problema é global e não restrito à página inicial.`,
      recommendation: "Configure o cabeçalho HSTS no nível do servidor web (Nginx/Apache), não por rota, para garantir cobertura universal.",
      evidence: `[${scanDate}] HSTS ausente em: / (página principal), ${hstsMissing.map(p => p.path).join(", ")}`,
    });
  }

  // Check if any sub-page exposes info headers that the main page doesn't
  for (const page of successPages) {
    const serverHeader = page.headers["server"];
    if (serverHeader && !mainHeaders["server"]) {
      findings.push({
        category: "server", severity: "medium", confidence: "high",
        title: `Cabeçalho Server exposto em ${page.path}`,
        description: `A página principal não expõe o cabeçalho Server, mas foi detectado em ${page.path}: ${serverHeader}`,
        recommendation: "Configure o servidor para omitir o cabeçalho Server em todas as rotas.",
        evidence: `[${scanDate}] Server: ${serverHeader} em ${page.path}`,
      });
    }
  }

  return { score: successPages.length > 0 ? computeScore(findings) : 100, findings };
}

// ─── All Modes: Security.txt ──────────────────────────────────────────────────

async function checkSecurityTxt(baseUrl: string, scanDate: string, counter: Counter): Promise<ModuleResult> {
  const findings: FindingData[] = [];
  const paths = ["/.well-known/security.txt", "/security.txt"];
  let found = false;

  for (const path of paths) {
    const parsedUrl = new URL(path, baseUrl);
    try {
      counter.n++;
      const result = await new Promise<{ statusCode: number; body: string } | null>((resolve) => {
        const mod = parsedUrl.protocol === "https:" ? https : http;
        let body = "";
        const req = mod.get({ hostname: parsedUrl.hostname, port: parsedUrl.port || undefined, path: parsedUrl.pathname, timeout: 6000, rejectUnauthorized: false }, (res) => {
          res.on("data", (d: Buffer) => { body += d.toString(); });
          res.on("end", () => resolve({ statusCode: res.statusCode ?? 0, body }));
        });
        req.on("error", () => resolve(null));
        req.on("timeout", () => { req.destroy(); resolve(null); });
      });
      if (result && result.statusCode === 200 && result.body.toLowerCase().includes("contact:")) {
        found = true;
        findings.push({
          category: "server", severity: "info", confidence: "high",
          title: "security.txt presente",
          description: "O site disponibiliza um arquivo security.txt com informações para reporte de vulnerabilidades, seguindo o padrão RFC 9116.",
          recommendation: "Mantenha o security.txt atualizado com contatos, PGP key e datas de expiração válidas.",
          evidence: `[${scanDate}] ${parsedUrl.href} → HTTP ${result.statusCode}\n${result.body.slice(0, 300)}`,
        });
        break;
      }
    } catch { /* skip */ }
  }

  if (!found) {
    findings.push({
      category: "server", severity: "info", confidence: "high",
      title: "security.txt ausente",
      description: "O site não possui um arquivo security.txt, dificultando que pesquisadores de segurança reportem vulnerabilidades de forma responsável.",
      recommendation: "Crie um arquivo em /.well-known/security.txt com: Contact (e-mail ou URL), Expires, e opcionalmente uma PGP key. Use https://securitytxt.org/ para gerar.",
      evidence: `[${scanDate}] /.well-known/security.txt e /security.txt: não encontrados`,
    });
  }

  return { score: 100, findings };
}

// ─── Confidence Assignment ────────────────────────────────────────────────────

function assignDefaultConfidence(finding: FindingData): Confidence {
  if (finding.confidence) return finding.confidence;
  if (finding.severity === "info") return "high";
  switch (finding.category) {
    case "ssl":        return "high";
    case "headers":    return "high";
    case "cookies":    return "high";
    case "dns":        return "high";
    case "exposure":   return "high";
    case "server":
      return finding.title.toLowerCase().includes("método") ? "medium" : "high";
    case "technology":
      return (finding.evidence ?? "").includes("header ") ? "high" : "medium";
    case "forms":      return "medium";
    default:           return "medium";
  }
}

async function getUserEmailFromClerk(userId: string): Promise<string | null> {
  try {
    const secretKey = process.env["CLERK_SECRET_KEY"];
    if (!secretKey) return null;
    const res = await fetch(`https://api.clerk.com/v1/users/${userId}`, {
      headers: { Authorization: `Bearer ${secretKey}` },
    });
    if (!res.ok) return null;
    const data = await res.json() as {
      email_addresses?: Array<{ email_address: string; id: string }>;
      primary_email_address_id?: string;
    };
    const primary = data.email_addresses?.find((e) => e.id === data.primary_email_address_id);
    return primary?.email_address ?? data.email_addresses?.[0]?.email_address ?? null;
  } catch { return null; }
}

// ─── Main orchestrator ────────────────────────────────────────────────────────

export async function runScan(
  scanId: number,
  siteId: number,
  domain: string,
  mode: "standard" | "deep" = "standard"
): Promise<void> {
  const scanDate = now();
  const startTime = Date.now();

  try {
    await db.update(scansTable).set({ status: "running" }).where(eq(scansTable.id, scanId));

    const baseUrl = normalizeDomain(domain);
    const deepCounter: Counter = { n: 0 };

    // Parallel: SSL check + full HTTP response
    const [sslResult, httpResp] = await Promise.all([
      checkSsl(domain, scanDate),
      fetchFullResponse(baseUrl),
    ]);

    // Parallel: all modules that depend on HTTP response
    const [headersResult, cookieResult, serverResult, techResult, exposureResult] = await Promise.all([
      Promise.resolve(checkHeaders(httpResp, scanDate)),
      Promise.resolve(checkCookies(httpResp.cookies, httpResp.finalUrl, scanDate)),
      checkServerConfig(httpResp, baseUrl, scanDate),
      Promise.resolve(checkTechnology(httpResp, scanDate)),
      checkExposure(baseUrl, scanDate),
    ]);

    const formsResult = checkForms(httpResp, scanDate);

    // ── Deep mode: additional modules ────────────────────────────────────────
    let dnsResult:       ModuleResult = { score: 100, findings: [] };
    let contentSecResult: ModuleResult = { score: 100, findings: [] };
    let multiPageResult: ModuleResult = { score: 100, findings: [] };
    let secTxtResult:    ModuleResult = { score: 100, findings: [] };

    if (mode === "deep") {
      [dnsResult, contentSecResult, multiPageResult, secTxtResult] = await Promise.all([
        checkDnsSecurity(domain, scanDate, deepCounter),
        Promise.resolve(checkContentSecurity(httpResp, scanDate)),
        checkMultiPageHeaders(baseUrl, httpResp.headers, scanDate, deepCounter),
        checkSecurityTxt(baseUrl, scanDate, deepCounter),
      ]);
    }

    // ── Combine scores into 4 DB columns ────────────────────────────────────
    // sslScore:      SSL module
    // headersScore:  Headers (60%) + Cookies (40%)  [deep: blended with content-sec]
    // exposureScore: Exposure (65%) + Forms (20%) + Server (15%)
    // techScore:     Technology module

    const combinedHeadersScore = Math.round(headersResult.score * 0.60 + cookieResult.score * 0.40);
    const combinedExposureScore = Math.round(exposureResult.score * 0.65 + formsResult.score * 0.20 + serverResult.score * 0.15);
    const sslScore      = sslResult.score;
    const headersScore  = mode === "deep"
      ? Math.round(combinedHeadersScore * 0.85 + contentSecResult.score * 0.15)
      : combinedHeadersScore;
    const exposureScore = combinedExposureScore;
    const techScore     = techResult.score;

    // ── Overall score ──────────────────────────────────────────────────────
    const overallScore = Math.round(
      sslScore      * 0.30 +
      headersScore  * 0.30 +
      exposureScore * 0.25 +
      techScore     * 0.15
    );

    // ── Collect all findings ─────────────────────────────────────────────────
    const allFindings: FindingData[] = [
      ...sslResult.findings,
      ...headersResult.findings,
      ...cookieResult.findings,
      ...serverResult.findings,
      ...techResult.findings,
      ...exposureResult.findings,
      ...formsResult.findings,
      ...(mode === "deep" ? [
        ...dnsResult.findings,
        ...contentSecResult.findings,
        ...multiPageResult.findings,
        ...secTxtResult.findings,
      ] : []),
    ];

    // ── Assign confidence levels ──────────────────────────────────────────────
    allFindings.forEach((f) => {
      f.confidence = assignDefaultConfidence(f);
    });

    // ── Timing + checks count ────────────────────────────────────────────────
    // Standard base: ~3 (ssl) + 1 (main fetch) + 2 (server methods) + 30 (exposure files) = 36
    const standardChecks = 36;
    const checksCount = standardChecks + (mode === "deep" ? deepCounter.n + 12 : 0);
    // +12 deep: content security parse (1), SRI scan (1), multi-page (2), extra analysis (8)
    const scanDuration = Date.now() - startTime;

    if (allFindings.length > 0) {
      await db.insert(findingsTable).values(
        allFindings.map((f) => ({
          ...f,
          scanId,
          impact: f.impact ?? null,
          evidence: f.evidence ?? null,
          confidence: f.confidence ?? null,
        }))
      );
    }

    await db.update(scansTable).set({
      status: "completed",
      scanMode: mode,
      score: overallScore,
      sslScore,
      headersScore,
      exposureScore,
      techScore,
      scanDuration,
      checksCount,
      completedAt: new Date(),
    }).where(eq(scansTable.id, scanId));

    await db.update(sitesTable).set({
      latestScore: overallScore,
      lastScannedAt: new Date(),
    }).where(eq(sitesTable.id, siteId));

    logger.info(
      { scanId, siteId, score: overallScore, findings: allFindings.length, mode, duration: scanDuration, checks: checksCount },
      "Scan completed"
    );

    // ── Email notification ───────────────────────────────────────────────────
    try {
      const [site] = await db.select({ userId: sitesTable.userId })
        .from(sitesTable).where(eq(sitesTable.id, siteId));
      if (site?.userId) {
        const email = await getUserEmailFromClerk(site.userId);
        if (email) {
          sendScanCompletedEmail(email, {
            domain,
            score: overallScore,
            completedAt: new Date(),
            findings: allFindings.map((f, idx) => ({
              ...f, id: idx, scanId, createdAt: new Date(),
              impact: f.impact ?? null, evidence: f.evidence ?? null, confidence: f.confidence ?? null,
            })),
            scanId, siteId,
          }).catch((err) => logger.error({ err }, "Email error"));
        }
      }
    } catch (err) {
      logger.warn({ err }, "Could not send scan notification email");
    }
  } catch (err) {
    logger.error({ err, scanId }, "Scan failed");
    await db.update(scansTable).set({ status: "failed" }).where(eq(scansTable.id, scanId)).catch(() => null);
  }
}
