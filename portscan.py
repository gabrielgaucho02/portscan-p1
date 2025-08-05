import socket
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from colorama import init, Fore

init(autoreset=True)

def banner_grab(host, port):
    try:
        with socket.socket() as s:
            s.settimeout(1)
            s.connect((host, port))
            s.send(b"HEAD / HTTP/1.1\r\nHost: {}\r\n\r\n".format(host).encode())
            return s.recv(1024).decode(errors="ignore").strip()
    except:
        return "N/A"

def scan_port(host, port, verbose=False, grab_banner=False):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(1)
            result = client.connect_ex((host, port))
            if result == 0:
                service = socket.getservbyport(port, 'tcp') if port <= 49151 else "Desconhecido"
                output = f"[+] Porta {port}/TCP aberta - Serviço: {service}"
                if grab_banner:
                    banner = banner_grab(host, port)
                    output += f" - Banner: {banner}"
                print(Fore.GREEN + output)
                return output
            elif verbose:
                print(Fore.YELLOW + f"[-] Porta {port}/TCP fechada ou filtrada")
    except Exception as e:
        if verbose:
            print(Fore.RED + f"[!] Erro na porta {port}: {e}")
    return None

def parse_ports(port_str):
    ports = set()
    for part in port_str.split(','):
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    return sorted(list(ports))

def save_results(results, filename="scan_result.txt"):
    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(results))
    print(Fore.CYAN + f"\n[✔] Resultados salvos em: {filename}")

def main():
    parser = argparse.ArgumentParser(description="PortScanner para uso em Pentest")
    parser.add_argument("host", help="Endereço IP ou domínio")
    parser.add_argument("ports", help="Portas ex: 22,80,443 ou 1-1024")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Número de threads")
    parser.add_argument("-v", "--verbose", action="store_true", help="Mostrar portas fechadas")
    parser.add_argument("-b", "--banner", action="store_true", help="Tentar capturar banner dos serviços")
    parser.add_argument("-o", "--output", help="Salvar resultados em arquivo")

    args = parser.parse_args()

    try:
        socket.gethostbyname(args.host)
    except:
        print(Fore.RED + "[!] Host inválido")
        return

    print(Fore.CYAN + f"\n[~] Iniciando scan em: {args.host}")
    print(Fore.CYAN + f"[~] Portas alvo: {args.ports}")
    print(Fore.CYAN + f"[~] Threads: {args.threads}")
    print(Fore.CYAN + f"[~] Hora de início: {datetime.now().strftime('%H:%M:%S')}\n")

    ports = parse_ports(args.ports)
    results = []

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = [executor.submit(scan_port, args.host, port, args.verbose, args.banner) for port in ports]
        for future in futures:
            result = future.result()
            if result:
                results.append(result)

    if args.output:
        save_results(results, args.output)

if __name__ == "__main__":
    main()
