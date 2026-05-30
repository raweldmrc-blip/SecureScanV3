import { ReactNode } from "react";
import { Link, useLocation } from "wouter";
import { useUser, useClerk } from "@clerk/react";
import { Shield, LayoutDashboard, Globe, LogOut, Menu } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTrigger } from "@/components/ui/sheet";

interface AppLayoutProps {
  children: ReactNode;
}

export default function AppLayout({ children }: AppLayoutProps) {
  const [location] = useLocation();
  const { user } = useUser();
  const { signOut } = useClerk();
  const basePath = import.meta.env.BASE_URL.replace(/\/$/, "");

  const navItems = [
    { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
    { href: "/sites", label: "Sites", icon: Globe },
  ];

  const NavLinks = () => (
    <>
      {navItems.map((item) => {
        const isActive = location.startsWith(item.href);
        return (
          <Link key={item.href} href={item.href} className={`flex items-center gap-3 px-3 py-2 rounded-md transition-colors ${isActive ? "bg-primary/10 text-primary font-medium" : "text-muted-foreground hover:bg-muted hover:text-foreground"}`}>
            <item.icon className="h-5 w-5" />
            {item.label}
          </Link>
        );
      })}
    </>
  );

  return (
    <div className="min-h-screen bg-background flex w-full">
      {/* Desktop Sidebar */}
      <aside className="hidden md:flex flex-col w-64 border-r bg-card h-screen sticky top-0">
        <div className="p-6">
          <Link href="/dashboard" className="flex items-center gap-2">
            <div className="bg-primary p-1.5 rounded-lg">
              <Shield className="h-6 w-6 text-white" />
            </div>
            <span className="text-xl font-bold text-foreground">SecureScan</span>
          </Link>
        </div>
        
        <nav className="flex-1 px-4 space-y-1">
          <NavLinks />
        </nav>

        <div className="p-4 border-t">
          <div className="mb-4 px-3 py-2 bg-muted rounded-md flex items-center justify-between">
            <div className="text-sm">
              <p className="font-medium text-foreground">{user?.firstName || user?.emailAddresses[0]?.emailAddress?.split('@')[0] || 'Usuário'}</p>
              <p className="text-xs text-muted-foreground">Plano Profissional</p>
            </div>
          </div>
          <Button 
            variant="ghost" 
            className="w-full justify-start text-muted-foreground hover:text-foreground" 
            onClick={() => signOut({ redirectUrl: basePath || "/" })}
          >
            <LogOut className="h-5 w-5 mr-3" />
            Sair
          </Button>
        </div>
      </aside>

      {/* Mobile Header & Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="md:hidden flex items-center justify-between p-4 border-b bg-card sticky top-0 z-10">
          <Link href="/dashboard" className="flex items-center gap-2">
            <div className="bg-primary p-1 rounded-md">
              <Shield className="h-5 w-5 text-white" />
            </div>
            <span className="font-bold text-foreground">SecureScan</span>
          </Link>
          
          <Sheet>
            <SheetTrigger asChild>
              <Button variant="ghost" size="icon">
                <Menu className="h-6 w-6" />
              </Button>
            </SheetTrigger>
            <SheetContent side="left" className="w-64 p-0 flex flex-col">
              <div className="p-6 pb-2">
                <span className="text-xl font-bold">SecureScan</span>
              </div>
              <nav className="flex-1 px-4 py-4 space-y-1">
                <NavLinks />
              </nav>
              <div className="p-4 border-t">
                <div className="mb-4">
                  <p className="font-medium text-sm">{user?.firstName || user?.emailAddresses[0]?.emailAddress}</p>
                </div>
                <Button variant="ghost" className="w-full justify-start" onClick={() => signOut({ redirectUrl: basePath || "/" })}>
                  <LogOut className="h-5 w-5 mr-3" />
                  Sair
                </Button>
              </div>
            </SheetContent>
          </Sheet>
        </header>

        <main className="flex-1 p-4 md:p-8 max-w-7xl mx-auto w-full">
          {children}
        </main>
      </div>
    </div>
  );
}
