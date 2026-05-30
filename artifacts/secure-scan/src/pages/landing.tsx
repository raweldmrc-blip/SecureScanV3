import { motion } from "framer-motion";
import { Link } from "wouter";
import { Shield, Lock, Search, Activity, CheckCircle2, AlertTriangle, ArrowRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export default function LandingPage() {
  return (
    <div className="min-h-screen bg-background flex flex-col">
      {/* Header */}
      <header className="py-6 px-6 md:px-12 flex items-center justify-between border-b bg-card/50 backdrop-blur-sm sticky top-0 z-50">
        <div className="flex items-center gap-2">
          <div className="bg-primary p-1.5 rounded-lg">
            <Shield className="h-6 w-6 text-white" />
          </div>
          <span className="text-xl font-bold tracking-tight">SecureScan</span>
        </div>
        <div className="flex items-center gap-4">
          <Link href="/sign-in" className="text-sm font-medium text-muted-foreground hover:text-foreground transition-colors">
            Entrar
          </Link>
          <Link href="/sign-up" className="inline-flex h-9 items-center justify-center rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground shadow transition-colors hover:bg-primary/90">
            Começar Grátis
          </Link>
        </div>
      </header>

      <main className="flex-1">
        {/* Hero Section */}
        <section className="py-24 px-6 md:px-12 text-center max-w-4xl mx-auto flex flex-col items-center">
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5 }}
          >
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-primary/10 text-primary text-sm font-medium mb-8">
              <Shield className="h-4 w-4" />
              <span>O co-piloto de segurança para o seu site</span>
            </div>
            <h1 className="text-5xl md:text-7xl font-extrabold tracking-tight text-foreground mb-6 leading-tight">
              Clareza total sobre a segurança do seu site.
            </h1>
            <p className="text-xl text-muted-foreground mb-10 max-w-2xl mx-auto">
              Sem termos técnicos complicados. Descubra vulnerabilidades, entenda os riscos e saiba exatamente como corrigir.
            </p>
            
            <div className="flex flex-col sm:flex-row gap-3 w-full max-w-md mx-auto">
              <Input 
                placeholder="seusite.com.br" 
                className="h-12 text-lg shadow-sm"
              />
              <Link href="/sign-up">
                <Button size="lg" className="w-full sm:w-auto h-12 px-8 text-base">
                  Analisar Agora
                  <ArrowRight className="ml-2 h-5 w-5" />
                </Button>
              </Link>
            </div>
          </motion.div>
        </section>

        {/* Features Grid */}
        <section className="py-24 bg-muted/30">
          <div className="max-w-6xl mx-auto px-6 md:px-12">
            <div className="text-center mb-16">
              <h2 className="text-3xl font-bold mb-4">Análise completa em segundos</h2>
              <p className="text-muted-foreground max-w-2xl mx-auto">Monitoramos continuamente as camadas mais críticas da sua infraestrutura web.</p>
            </div>
            
            <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-8">
              {[
                { icon: Lock, title: "SSL e Criptografia", desc: "Validamos seus certificados e configurações HTTPS para garantir dados seguros." },
                { icon: Search, title: "Exposição de Dados", desc: "Procuramos arquivos sensíveis e diretórios expostos acidentalmente." },
                { icon: Activity, title: "HTTP Headers", desc: "Verificamos as políticas de segurança transmitidas pelo seu servidor." },
                { icon: AlertTriangle, title: "Tecnologia Desatualizada", desc: "Identificamos frameworks e bibliotecas com vulnerabilidades conhecidas." }
              ].map((feature, i) => (
                <motion.div 
                  key={i}
                  initial={{ opacity: 0, y: 20 }}
                  whileInView={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.5, delay: i * 0.1 }}
                  viewport={{ once: true }}
                  className="bg-card p-6 rounded-xl border shadow-sm hover:shadow-md transition-shadow"
                >
                  <div className="bg-primary/10 w-12 h-12 rounded-lg flex items-center justify-center mb-4">
                    <feature.icon className="h-6 w-6 text-primary" />
                  </div>
                  <h3 className="text-lg font-semibold mb-2">{feature.title}</h3>
                  <p className="text-muted-foreground text-sm leading-relaxed">{feature.desc}</p>
                </motion.div>
              ))}
            </div>
          </div>
        </section>

        {/* Pricing */}
        <section className="py-24 max-w-5xl mx-auto px-6 md:px-12">
          <div className="text-center mb-16">
            <h2 className="text-3xl font-bold mb-4">Planos simples e transparentes</h2>
            <p className="text-muted-foreground">Escolha o nível de proteção ideal para o seu negócio.</p>
          </div>
          
          <div className="grid md:grid-cols-3 gap-8 items-center">
            {/* Free */}
            <div className="bg-card rounded-2xl border p-8 shadow-sm">
              <h3 className="text-xl font-semibold mb-2">Gratuito</h3>
              <div className="flex items-baseline gap-1 mb-6">
                <span className="text-4xl font-bold">R$0</span>
                <span className="text-muted-foreground">/mês</span>
              </div>
              <ul className="space-y-4 mb-8">
                <li className="flex items-center gap-3 text-sm">
                  <CheckCircle2 className="h-5 w-5 text-green-500" />
                  <span>1 site monitorado</span>
                </li>
                <li className="flex items-center gap-3 text-sm">
                  <CheckCircle2 className="h-5 w-5 text-green-500" />
                  <span>Scan semanal automático</span>
                </li>
                <li className="flex items-center gap-3 text-sm">
                  <CheckCircle2 className="h-5 w-5 text-green-500" />
                  <span>Relatórios básicos</span>
                </li>
              </ul>
              <Link href="/sign-up" className="block w-full">
                <Button variant="outline" className="w-full">Criar Conta</Button>
              </Link>
            </div>
            
            {/* Pro */}
            <div className="bg-primary text-primary-foreground rounded-2xl border-primary p-8 shadow-lg relative transform md:-translate-y-4">
              <div className="absolute top-0 right-0 bg-orange-500 text-white text-xs font-bold px-3 py-1 rounded-bl-lg rounded-tr-xl uppercase tracking-wider">
                MAIS POPULAR
              </div>
              <h3 className="text-xl font-semibold mb-2">Profissional</h3>
              <div className="flex items-baseline gap-1 mb-6">
                <span className="text-4xl font-bold">R$97</span>
                <span className="text-primary-foreground/80">/mês</span>
              </div>
              <ul className="space-y-4 mb-8">
                <li className="flex items-center gap-3 text-sm">
                  <CheckCircle2 className="h-5 w-5 text-green-400" />
                  <span>Até 5 sites monitorados</span>
                </li>
                <li className="flex items-center gap-3 text-sm">
                  <CheckCircle2 className="h-5 w-5 text-green-400" />
                  <span>Scan diário automático</span>
                </li>
                <li className="flex items-center gap-3 text-sm">
                  <CheckCircle2 className="h-5 w-5 text-green-400" />
                  <span>Alertas por email</span>
                </li>
                <li className="flex items-center gap-3 text-sm">
                  <CheckCircle2 className="h-5 w-5 text-green-400" />
                  <span>Recomendações detalhadas</span>
                </li>
              </ul>
              <Link href="/sign-up" className="block w-full">
                <Button className="w-full bg-white text-primary hover:bg-gray-100">Assinar Pro</Button>
              </Link>
            </div>

            {/* Enterprise */}
            <div className="bg-card rounded-2xl border p-8 shadow-sm">
              <h3 className="text-xl font-semibold mb-2">Enterprise</h3>
              <div className="flex items-baseline gap-1 mb-6">
                <span className="text-4xl font-bold">R$497</span>
                <span className="text-muted-foreground">/mês</span>
              </div>
              <ul className="space-y-4 mb-8">
                <li className="flex items-center gap-3 text-sm">
                  <CheckCircle2 className="h-5 w-5 text-green-500" />
                  <span>Sites ilimitados</span>
                </li>
                <li className="flex items-center gap-3 text-sm">
                  <CheckCircle2 className="h-5 w-5 text-green-500" />
                  <span>Scan contínuo (hora em hora)</span>
                </li>
                <li className="flex items-center gap-3 text-sm">
                  <CheckCircle2 className="h-5 w-5 text-green-500" />
                  <span>Suporte prioritário</span>
                </li>
              </ul>
              <Link href="/sign-up" className="block w-full">
                <Button variant="outline" className="w-full">Falar com Consultor</Button>
              </Link>
            </div>
          </div>
        </section>
      </main>
      
      <footer className="py-8 text-center border-t bg-card text-muted-foreground text-sm">
        <p>© {new Date().getFullYear()} SecureScan. Protegendo a web brasileira.</p>
      </footer>
    </div>
  );
}
