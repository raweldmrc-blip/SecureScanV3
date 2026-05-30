import https from "https";
import http from "http";
import tls from "tls";
import { db } from "@workspace/db";
import { scansTable, findingsTable, sitesTable } from "@workspace/db";
import { eq } from "drizzle-orm";
import { logger } from "./logger";
import { sendScanCompletedEmail } from "./emailService";

interface FindingData {
  category: string;
  severity: string;
  title: string;
  description: string;
  impact?: string;
  recommendation: string;
  evidence?: string;
}

interface ModuleResult {
  score: number;
  findings: FindingData[];
}

function normalizeDomain(domain: string): string {
  let d = domain.trim().toLowerCase();
  if (!d.startsWith("http://") && !d.startsWith("https://")) d = "https://" + d;
  return d;
}

async function fetchHeaders(url: string): Promise<{ headers: Record<string, string>; statusCode: number }> {
  return new Promise((resolve) => {
    const timeout = setTimeout(() => resolve({ headers: {}, statusCode: 0 }), 10000);
    const req = (url.startsWith("https") ? https : http).request(
      url, { method: "HEAD", rejectUnauthorized: false },
      (res) => {
        clearTimeout(timeout);
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (v) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
        }
        resolve({ headers, statusCode: res.statusCode ?? 0 });
      }
    );
    req.on("error", () => { clearTimeout(timeout); resolve({ headers: {}, statusCode: 0 }); });
    req.end();
  });
}

async function checkSsl(domain: string): Promise<ModuleResult> {
  const findings: FindingData[] = [];
  let score = 100;
  const host = new URL(normalizeDomain(domain)).hostname;

  return new Promise((resolve) => {
    const timeout = setTimeout(() => {
      findings.push({
        category: "ssl", severity: "high",
        title: "Verificação SSL/TLS falhou",
        description: "Não foi possível estabelecer conexão SSL com o servidor.",
        impact: "O site pode estar inacessível via HTTPS ou com certificado inválido. Visitantes verão alertas de segurança e provavelmente abandonarão a página antes mesmo de ver o conteúdo.",
        recommendation: "Verifique se o servidor suporta HTTPS e tem um certificado válido instalado. Confirme que a porta 443 está aberta.",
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
          category: "ssl", severity: "critical",
          title: "Certificado SSL inválido ou ausente",
          description: "O servidor não apresentou um certificado SSL válido.",
          impact: "Todos os navegadores modernos bloqueiam o acesso ao site exibindo tela de erro vermelha. Dados transmitidos entre o usuário e o servidor não têm criptografia, expondo senhas, dados de cartão e informações pessoais a qualquer interceptador na rede.",
          recommendation: "Instale um certificado SSL válido de uma CA confiável. O Let's Encrypt oferece certificados gratuitos via Certbot.",
        });
        score -= 50;
      } else {
        const expiry = new Date(cert.valid_to);
        const daysLeft = Math.floor((expiry.getTime() - Date.now()) / 86400000);

        if (daysLeft < 0) {
          findings.push({
            category: "ssl", severity: "critical",
            title: "Certificado SSL expirado",
            description: `O certificado SSL expirou em ${cert.valid_to}.`,
            impact: "Visitantes veem um aviso vermelho de 'Sua conexão não é privada' e a maioria abandona o site imediatamente. O tráfego cai drasticamente e o Google penaliza o ranking. Dados transmitidos ficam desprotegidos.",
            recommendation: "Renove o certificado SSL imediatamente. Configure renovação automática para evitar recorrência (ex: Certbot com cron).",
            evidence: `Expirou em: ${cert.valid_to}`,
          });
          score -= 50;
        } else if (daysLeft < 14) {
          findings.push({
            category: "ssl", severity: "high",
            title: "Certificado SSL expira em breve",
            description: `O certificado SSL expira em ${daysLeft} dias.`,
            impact: "Se não renovado a tempo, o site exibirá erros críticos de segurança para todos os visitantes, causando queda brusca de tráfego e perda de confiança dos usuários.",
            recommendation: "Renove o certificado SSL agora. Configure renovação automática (ex: Certbot) para evitar esta situação.",
            evidence: `Expira em: ${cert.valid_to} (${daysLeft} dias)`,
          });
          score -= 20;
        } else if (daysLeft < 30) {
          findings.push({
            category: "ssl", severity: "medium",
            title: "Certificado SSL expira em menos de 30 dias",
            description: `O certificado SSL expira em ${daysLeft} dias.`,
            impact: "Há risco de o certificado expirar se a renovação atrasar. Expiração causa interrupção total do site com alertas de segurança para visitantes.",
            recommendation: "Programe a renovação do certificado SSL. Ideal: configure renovação automática via Certbot.",
            evidence: `Expira em: ${cert.valid_to} (${daysLeft} dias)`,
          });
          score -= 10;
        }

        if (
          cert.issuer && cert.subject &&
          JSON.stringify(cert.issuer) === JSON.stringify(cert.subject)
        ) {
          findings.push({
            category: "ssl", severity: "high",
            title: "Certificado SSL autoassinado",
            description: "O site usa um certificado SSL autoassinado, não reconhecido pelos navegadores.",
            impact: "Navegadores exibem alertas 'A conexão não é privada' e bloqueiam o acesso por padrão. Usuários que ignorem o aviso têm seus dados vulneráveis a ataques man-in-the-middle, onde um terceiro pode interceptar e ler toda a comunicação.",
            recommendation: "Substitua por um certificado de uma CA confiável. O Let's Encrypt emite certificados gratuitos e confiáveis para todos os navegadores.",
            evidence: `Emissor: ${cert.issuer?.CN || "desconhecido"}`,
          });
          score -= 25;
        }
      }

      if (protocol && (protocol.includes("TLSv1 ") || protocol.includes("TLSv1.1"))) {
        findings.push({
          category: "ssl", severity: "high",
          title: `Protocolo ${protocol} obsoleto em uso`,
          description: `O servidor aceita ${protocol}, um protocolo criptográfico com vulnerabilidades conhecidas.`,
          impact: "Atacantes podem explorar vulnerabilidades como POODLE e BEAST para descriptografar o tráfego entre o usuário e o servidor, mesmo com HTTPS ativo. Dados como senhas e sessões ficam expostos.",
          recommendation: "Desative TLS 1.0 e 1.1 no servidor web. Configure apenas TLS 1.2 e TLS 1.3.",
          evidence: `Protocolo detectado: ${protocol}`,
        });
        score -= 20;
      }

      resolve({ score: Math.max(0, score), findings });
    });

    socket.on("error", () => {
      clearTimeout(timeout);
      findings.push({
        category: "ssl", severity: "critical",
        title: "Site não usa HTTPS",
        description: "O site não tem HTTPS ativo ou o certificado SSL não está configurado.",
        impact: "Senhas, dados de formulários, informações de cartão de crédito e dados pessoais trafegam em texto puro na internet. Qualquer roteador ou dispositivo no caminho da conexão pode capturar esses dados. Navegadores marcam o site como 'Não Seguro' e o Google reduz seu posicionamento.",
        recommendation: "Instale um certificado SSL gratuito via Let's Encrypt (certbot.eff.org) e configure redirecionamento automático de HTTP para HTTPS.",
      });
      score = 0;
      resolve({ score: 0, findings });
    });
  });
}

async function checkHeaders(headers: Record<string, string>): Promise<ModuleResult> {
  const findings: FindingData[] = [];
  let score = 100;

  const securityHeaders: Array<{
    name: string; title: string; description: string; impact: string; recommendation: string; severity: "medium" | "high";
  }> = [
    {
      name: "content-security-policy",
      title: "Content-Security-Policy (CSP) ausente",
      description: "O cabeçalho CSP não está configurado, sem definir quais fontes de conteúdo são permitidas.",
      impact: "O site fica vulnerável a ataques XSS (Cross-Site Scripting). Atacantes podem injetar scripts maliciosos que roubam credenciais de usuários, sequestram sessões, redirecionam para páginas de phishing ou instalam malware nos visitantes. Um único formulário comprometido pode expor dados de todos os clientes.",
      recommendation: "Adicione 'Content-Security-Policy' com política restritiva. Exemplo mínimo: Content-Security-Policy: default-src 'self'; script-src 'self'.",
      severity: "high",
    },
    {
      name: "x-frame-options",
      title: "X-Frame-Options ausente",
      description: "Sem este cabeçalho, o site pode ser incorporado em iframes de outras páginas.",
      impact: "O site fica vulnerável a ataques de clickjacking, onde atacantes criam páginas falsas que incorporam seu site em um iframe invisível. O usuário pensa estar clicando em algo inofensivo mas na verdade clica em botões do seu site — podendo confirmar transferências, autorizar pagamentos ou alterar configurações sem perceber.",
      recommendation: "Adicione 'X-Frame-Options: DENY' (nunca incorporável) ou 'SAMEORIGIN' (incorporável apenas pelo próprio domínio).",
      severity: "medium",
    },
    {
      name: "x-content-type-options",
      title: "X-Content-Type-Options ausente",
      description: "Permite que navegadores interpretem o tipo MIME de arquivos de forma diferente do declarado.",
      impact: "Atacantes podem fazer o servidor servir scripts maliciosos disfarçados de imagens ou outros arquivos. O navegador, sem esta proteção, pode executar esse conteúdo como código, abrindo caminho para execução de scripts não autorizados.",
      recommendation: "Adicione 'X-Content-Type-Options: nosniff' — impede o navegador de 'adivinhar' o tipo do conteúdo.",
      severity: "medium",
    },
    {
      name: "strict-transport-security",
      title: "Strict-Transport-Security (HSTS) ausente",
      description: "Sem HSTS, o navegador não é instruído a usar sempre HTTPS para este site.",
      impact: "Mesmo com HTTPS configurado, usuários que acessam o site pela primeira vez via HTTP ficam vulneráveis a ataques SSL Stripping. Um atacante na mesma rede pode interceptar o primeiro acesso e rebaixar toda a sessão para HTTP não criptografado, expondo credenciais e dados.",
      recommendation: "Adicione 'Strict-Transport-Security: max-age=31536000; includeSubDomains'. Após confirmar que tudo funciona em HTTPS, adicione o flag 'preload'.",
      severity: "medium",
    },
    {
      name: "referrer-policy",
      title: "Referrer-Policy ausente",
      description: "Sem política de referrer, a URL completa da página atual é enviada em cada requisição externa.",
      impact: "URLs internas que contenham tokens de sessão, IDs de usuário, dados de filtros ou informações sensíveis em parâmetros são enviadas automaticamente para serviços externos (analytics, CDNs, widgets). Isso pode vazar dados confidenciais de usuários para terceiros sem consentimento.",
      recommendation: "Adicione 'Referrer-Policy: strict-origin-when-cross-origin'. Isso limita o referrer a apenas a origem (sem path/query) em requisições cross-origin.",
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
        impact: header.impact,
        recommendation: header.recommendation,
        evidence: `Cabeçalho '${header.name}' não encontrado na resposta HTTP`,
      });
      score -= header.severity === "high" ? 20 : 10;
    }
  }

  if (headers["server"] && /apache|nginx|iis|php/i.test(headers["server"])) {
    findings.push({
      category: "permissions", severity: "low",
      title: "Versão do servidor exposta no cabeçalho Server",
      description: `O cabeçalho 'Server' revela informações sobre o servidor: ${headers["server"]}`,
      impact: "Atacantes usam essas informações para identificar versões com CVEs conhecidos e escolher exploits específicos. Reduz o custo e esforço de um ataque direcionado ao seu servidor.",
      recommendation: "Configure o servidor para ocultar ou generalizar o cabeçalho Server. No Apache: 'ServerTokens Prod'. No Nginx: 'server_tokens off'.",
      evidence: `Server: ${headers["server"]}`,
    });
    score -= 5;
  }

  if (headers["x-powered-by"]) {
    findings.push({
      category: "permissions", severity: "low",
      title: "X-Powered-By expõe tecnologia do backend",
      description: `O cabeçalho X-Powered-By revela: ${headers["x-powered-by"]}`,
      impact: "Revela a stack tecnológica do backend, incluindo versão do framework. Facilita busca de vulnerabilidades específicas dessa versão em bancos de CVEs públicos.",
      recommendation: "No Node.js/Express: app.disable('x-powered-by'). No PHP: expose_php = Off no php.ini.",
      evidence: `X-Powered-By: ${headers["x-powered-by"]}`,
    });
    score -= 5;
  }

  return { score: Math.max(0, score), findings };
}

async function checkExposure(baseUrl: string): Promise<ModuleResult> {
  const findings: FindingData[] = [];
  let score = 100;

  const sensitiveFiles: Array<{
    path: string; title: string; severity: "critical" | "high" | "medium" | "low" | "info"; impact: string;
  }> = [
    {
      path: "/.env",
      title: "Arquivo .env exposto publicamente",
      severity: "critical",
      impact: "O arquivo .env geralmente contém credenciais de banco de dados, chaves de API secretas, tokens OAuth, senhas e segredos de sessão. Com acesso a este arquivo, um atacante pode comprometer completamente o sistema, acessar o banco de dados, impersonar a aplicação e escalar para outros serviços integrados.",
    },
    {
      path: "/.git/config",
      title: "Repositório Git exposto",
      severity: "critical",
      impact: "O repositório Git exposto revela todo o histórico de código do projeto, incluindo credenciais e chaves secretas que possam ter sido commitadas por engano, a arquitetura completa da aplicação e potencialmente branches de desenvolvimento com vulnerabilidades ainda não corrigidas.",
    },
    {
      path: "/wp-config.php",
      title: "wp-config.php acessível",
      severity: "critical",
      impact: "Este arquivo contém as credenciais do banco de dados MySQL do WordPress (host, usuário, senha, nome do banco) e as chaves secretas da instalação. Com acesso, um atacante pode ler e modificar todo o conteúdo do site, criar contas administradoras e comprometer dados de todos os usuários cadastrados.",
    },
    {
      path: "/phpinfo.php",
      title: "phpinfo() exposto",
      severity: "high",
      impact: "Revela configurações internas do PHP e servidor, versões exatas de todos os módulos, caminhos de diretórios internos e variáveis de ambiente. Essas informações são usadas por atacantes para planejar ataques específicos explorando versões vulneráveis dos componentes identificados.",
    },
    {
      path: "/backup.sql",
      title: "Backup de banco de dados exposto",
      severity: "critical",
      impact: "Um dump de banco de dados expõe absolutamente todos os dados armazenados: cadastros de usuários, senhas (mesmo em hash, passíveis de quebra), transações, dados pessoais, financeiros e qualquer outra informação do sistema. Representa grave violação de dados com implicações legais sérias (LGPD).",
    },
    {
      path: "/.htaccess",
      title: "Arquivo .htaccess acessível",
      severity: "medium",
      impact: "Revela regras de acesso, redirecionamentos e configurações de segurança do servidor Apache. Atacantes podem identificar áreas protegidas por senhas, URLs internas sensíveis e usar as configurações para contornar restrições de acesso.",
    },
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
          if (res.statusCode === 200) {
            findings.push({
              category: "exposure",
              severity: file.severity,
              title: file.title,
              description: `O arquivo ${file.path} está publicamente acessível e pode conter informações sensíveis críticas.`,
              impact: file.impact,
              recommendation: `Bloqueie imediatamente o acesso ao arquivo ${file.path} via configuração do servidor web (regra no .htaccess, nginx.conf ou similar) e mova arquivos sensíveis para fora do diretório público.`,
              evidence: `${file.path} retornou HTTP ${res.statusCode}`,
            });
            const deductions: Record<string, number> = { critical: 30, high: 20, medium: 10, low: 5 };
            score -= deductions[file.severity] ?? 0;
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

function checkTechnology(headers: Record<string, string>): ModuleResult {
  const findings: FindingData[] = [];
  let score = 100;

  const techPatterns: Array<{ header: string; pattern: RegExp; name: string; impact: string }> = [
    {
      header: "x-powered-by",
      pattern: /php\/(\d+\.\d+)/i,
      name: "PHP",
      impact: "Versões específicas do PHP possuem CVEs (vulnerabilidades públicas) documentadas. Com a versão exata, atacantes podem usar ferramentas automatizadas para explorar falhas conhecidas nessa versão, como injeção de código, execução remota ou escalonamento de privilégios.",
    },
    {
      header: "server",
      pattern: /apache\/(\d+\.\d+\.\d+)/i,
      name: "Apache",
      impact: "Versões específicas do Apache possuem vulnerabilidades documentadas. A exposição permite que atacantes identifiquem exploits exatos para a versão instalada, incluindo vulnerabilidades como path traversal, execução remota de código e bypass de autenticação.",
    },
    {
      header: "server",
      pattern: /nginx\/(\d+\.\d+\.\d+)/i,
      name: "Nginx",
      impact: "Com a versão exata do Nginx, atacantes podem buscar CVEs específicos para essa versão e usar exploits públicos. Alguns incluem buffer overflow, bypass de configurações e vulnerabilidades de proxy reverso.",
    },
  ];

  for (const tech of techPatterns) {
    const value = headers[tech.header];
    if (value) {
      const match = value.match(tech.pattern);
      if (match) {
        findings.push({
          category: "technology", severity: "medium",
          title: `Versão do ${tech.name} exposta nos headers`,
          description: `O servidor revela a versão exata do ${tech.name} nos cabeçalhos HTTP.`,
          impact: tech.impact,
          recommendation: `Configure o ${tech.name} para não expor informações de versão. Apache: 'ServerTokens Prod; ServerSignature Off'. Nginx: 'server_tokens off'.`,
          evidence: `Detectado: ${tech.name} ${match[1]}`,
        });
        score -= 10;
      }
    }
  }

  if (findings.length === 0) {
    findings.push({
      category: "technology", severity: "info",
      title: "Tecnologias não identificadas via headers",
      description: "Não foram detectadas versões de software expostas nos cabeçalhos HTTP.",
      impact: undefined,
      recommendation: "Continue monitorando regularmente. A ausência de exposição de versão é uma boa prática de segurança.",
    });
  }

  return { score: Math.max(0, score), findings };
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
    const primary = data.email_addresses?.find(
      (e) => e.id === data.primary_email_address_id
    );
    return primary?.email_address ?? data.email_addresses?.[0]?.email_address ?? null;
  } catch {
    return null;
  }
}

export async function runScan(scanId: number, siteId: number, domain: string): Promise<void> {
  try {
    await db.update(scansTable).set({ status: "running" }).where(eq(scansTable.id, scanId));

    const baseUrl = normalizeDomain(domain);
    const { headers } = await fetchHeaders(baseUrl);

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
      sslResult.score * 0.35 +
      headersResult.score * 0.30 +
      exposureResult.score * 0.20 +
      techResult.score * 0.15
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

    // Send email notification (non-blocking)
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
            ...f,
            id: idx,
            scanId,
            createdAt: new Date(),
            impact: f.impact ?? null,
            evidence: f.evidence ?? null,
          })),
          scanId,
          siteId,
        }).catch((err) => logger.error({ err }, "Failed to send scan email"));
      }
    }
  } catch (err) {
    logger.error({ err, scanId }, "Scan failed");
    await db.update(scansTable).set({ status: "failed" }).where(eq(scansTable.id, scanId));
  }
}
