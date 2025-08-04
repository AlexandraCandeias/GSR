import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import socket
import threading
import time
from utils import (LSNMPvSMessage, LSNMPvSValidator, LSNMPvSMessageCache, 
                  IIDHandler, NotificationManager)
from security import LSNMPvSSecure

class LSNMPvSManagerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Gestor L-SNMPvS")
        self.root.geometry("600x500")
        
        # Configuração da rede
        self.AGENT_HOST = "127.0.0.1"
        self.AGENT_PORT = 16100
        self.BROADCAST_PORT = 16101
        self.TIMEOUT = 3

        # Inicializa validadores
        self.validator = LSNMPvSValidator()
        self.iid_handler = IIDHandler()
        self.message_cache = LSNMPvSMessageCache()

        # Inicializa segurança
        self.security = LSNMPvSSecure()

        # Variáveis de estado
        self.device_status = tk.StringVar(value="Normal")
        self.uptime = tk.StringVar(value="--")
        self.beacon_rate = tk.StringVar(value="5")
        self.luz_valor = tk.StringVar(value="--")
        self.temp_valor = tk.StringVar(value="--")
        
        # Inicializar sockets
        self.setup_network()
        
        # Criar interface
        self.create_gui()
        
        # Iniciar monitorização
        threading.Thread(target=self.receive_notifications, daemon=True).start()
        self.update_values()

    def setup_network(self):
        """Configura sockets de rede"""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(self.TIMEOUT)
        
        self.notify_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.notify_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.notify_sock.bind(("", self.BROADCAST_PORT))

    def create_gui(self):
        """Cria a interface gráfica melhorada"""
        # Frame principal
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky="nsew")

        # Status do dispositivo
        status_frame = ttk.LabelFrame(main_frame, text="Status do Dispositivo", padding="5")
        status_frame.grid(row=0, column=0, sticky="nsew", padx=5, pady=5)

        ttk.Label(status_frame, text="Estado:").grid(row=0, column=0, sticky="w")
        ttk.Label(status_frame, textvariable=self.device_status).grid(row=0, column=1, sticky="w")
        
        ttk.Label(status_frame, text="Uptime:").grid(row=1, column=0, sticky="w")
        ttk.Label(status_frame, textvariable=self.uptime).grid(row=1, column=1, sticky="w")

        # Configuração de Beacon
        beacon_frame = ttk.LabelFrame(main_frame, text="Configuração de Beacon", padding="5")
        beacon_frame.grid(row=1, column=0, sticky="nsew", padx=5, pady=5)

        ttk.Label(beacon_frame, text="Taxa (segundos):").grid(row=0, column=0, sticky="w")
        beacon_entry = ttk.Entry(beacon_frame, textvariable=self.beacon_rate, width=10)
        beacon_entry.grid(row=0, column=1, padx=5)
        ttk.Button(beacon_frame, text="Aplicar", command=self.set_beacon_rate).grid(row=0, column=2)

        # Sensores
        sensor_frame = ttk.LabelFrame(main_frame, text="Sensores", padding="5")
        sensor_frame.grid(row=2, column=0, sticky="nsew", padx=5, pady=5)

        ttk.Label(sensor_frame, text="Intensidade da Luz:").grid(row=0, column=0, sticky="w")
        ttk.Label(sensor_frame, textvariable=self.luz_valor).grid(row=0, column=1, sticky="w")
        
        ttk.Label(sensor_frame, text="Temperatura:").grid(row=1, column=0, sticky="w")
        ttk.Label(sensor_frame, textvariable=self.temp_valor).grid(row=1, column=1, sticky="w")

        # Controls
        control_frame = ttk.LabelFrame(main_frame, text="Controls", padding="5")
        control_frame.grid(row=3, column=0, sticky="nsew", padx=5, pady=5)

        # Controlo de luz
        ttk.Label(control_frame, text="Intensidade da Luz:").grid(row=0, column=0, sticky="w")
        self.luz_scale = ttk.Scale(control_frame, from_=0, to=100, orient="horizontal")
        self.luz_scale.grid(row=0, column=1, sticky="ew", padx=5)
        ttk.Button(control_frame, text="Aplicar", command=self.set_light).grid(row=0, column=2)

        # Controlo de temperatura
        ttk.Label(control_frame, text="Temperatura:").grid(row=1, column=0, sticky="w")
        self.temp_scale = ttk.Scale(control_frame, from_=16, to=30, orient="horizontal")
        self.temp_scale.grid(row=1, column=1, sticky="ew", padx=5)
        ttk.Button(control_frame, text="Aplicar", command=self.set_temperature).grid(row=1, column=2)

        # Botão de Reset
        reset_frame = ttk.Frame(main_frame)
        reset_frame.grid(row=4, column=0, sticky="nsew", padx=5, pady=5)
        ttk.Button(reset_frame, text="Reset Dispositivo", command=self.reset_device).grid(row=0, column=0)

        # Frame de Segurança
        security_frame = ttk.LabelFrame(main_frame, text="Segurança", padding="5")
        security_frame.grid(row=5, column=0, sticky="nsew", padx=5, pady=5)
        
        ttk.Button(security_frame, text="Importar Chave", 
                  command=self.import_key).grid(row=0, column=0, padx=5)
        ttk.Button(security_frame, text="Exportar Chave", 
                  command=self.export_key).grid(row=0, column=1, padx=5)

        # Configure grid weights
        self.root.grid_rowconfigure(0, weight=1)
        self.root.grid_columnconfigure(0, weight=1)
        main_frame.grid_columnconfigure(0, weight=1)
        
    def import_key(self):
        """Importa chave de segurança de arquivo"""
        try:
            filename = filedialog.askopenfilename(
                defaultextension=".key",
                filetypes=[("Key files", "*.key"), ("All files", "*.*")]
            )
            if filename:
                with open(filename, 'rb') as f:
                    key = f.read()
                    self.security = LSNMPvSSecure(key)
                messagebox.showinfo("Sucesso", "Chave importada com sucesso!")
        except Exception as e:
            messagebox.showerror("Erro", f"Erro ao importar chave: {e}")

    def export_key(self):
        """Exporta chave de segurança para arquivo"""
        try:
            filename = filedialog.asksaveasfilename(
                defaultextension=".key",
                filetypes=[("Key files", "*.key"), ("All files", "*.*")]
            )
            if filename:
                with open(filename, 'wb') as f:
                    f.write(self.security.key)
                messagebox.showinfo("Sucesso", "Chave exportada com sucesso!")
        except Exception as e:
            messagebox.showerror("Erro", f"Erro ao exportar chave: {e}")

    def send_request(self, msg_type, iid_list, value_list=None):
        """Envia pedido ao agente com validação rigorosa"""
        try:
            # Valida IIDs
            for iid in iid_list:
                valid, msg = self.validator.validate_iid(iid)
                if not valid:
                    print(f"IID inválido ({iid}): {msg}")
                    return None, "5"

            # Se for SET, valida valores
            if msg_type == "S":
                valid, msg = self.validator.validate_lists(iid_list, value_list)
                if not valid:
                    print(f"Erro de validação: {msg}")
                    return None, "8"

            # Cria mensagem
            msg = LSNMPvSMessage.create_message(msg_type, iid_list, value_list)
            if not msg:
                return None, "1"
            
            # Envia mensagem segura
            secure_msg = self.security.secure_message(msg)
            self.sock.sendto(secure_msg, (self.AGENT_HOST, self.AGENT_PORT))
            
            # Aguarda resposta
            data, _ = self.sock.recvfrom(2048)  
            
            # Processa resposta segura
            decrypted = self.security.unsecure_message(data)
            if not decrypted:
                return None, "1"  # Erro de autenticação
                
            message, error = LSNMPvSMessage.parse_message(decrypted.decode())
            
            print(f"Mensagem recebida - Erro: {error}")
            if error == "0" and message:
                print(f"Valores recebidos: {message.get('value_list', [])}")
            
            return message, error
            
        except socket.timeout:
            print("Timeout - Agente não respondeu")
            return None, "1"
        except Exception as e:
            print(f"Erro na comunicação: {e}")
            return None, "1"

    def update_values(self):
        """Atualiza valores dos sensores e estado do dispositivo"""
        try:
            # Consulta estados
            message, error = self.send_request("G", ["2.3.1", "2.3.2", "1.9", "1.7"])
            if error == "0" and message and len(message.get('value_list', [])) >= 4:
                values = message['value_list']
                self.luz_valor.set(f"{float(values[0]):.1f}%")
                self.temp_valor.set(f"{float(values[1]):.1f}°C")
                
                # Atualiza status do dispositivo
                status = int(values[2])
                status_str = "Standby" if status == 0 else "Normal" if status == 1 else "Erro"
                self.device_status.set(status_str)
                
                # Atualiza uptime
                self.uptime.set(values[3])
        except Exception as e:
            print(f"Erro ao atualizar valores: {e}")
        
        # Agendar próxima atualização
        self.root.after(1000, self.update_values)

    def receive_notifications(self):
        """Recebe notificações do agente"""
        while True:
            try:
                data, _ = self.notify_sock.recvfrom(2048)  
                
                # Processa notificação segura
                decrypted = self.security.unsecure_message(data)
                if not decrypted:
                    continue
                    
                message, error = LSNMPvSMessage.parse_message(decrypted.decode())
                
                if error == "0" and message['type'] == "N":
                    # Verifica duplicata
                    if self.message_cache.check_duplicate(message['message_id']):
                        continue
                        
                    # Atualizar interface na thread principal
                    self.root.after(0, self.update_from_notification, message)
            except Exception as e:
                print(f"\nErro ao receber notificação: {e}")

    def update_from_notification(self, message):
        """Atualiza interface com dados da notificação"""
        try:
            for iid, value in zip(message['iid_list'], message['value_list']):
                if iid == "2.3.1":
                    self.luz_valor.set(f"{float(value):.1f}%")
                elif iid == "2.3.2":
                    self.temp_valor.set(f"{float(value):.1f}°C")
                elif iid == "1.9":
                    status = int(value)
                    status_str = "Standby" if status == 0 else "Normal" if status == 1 else "Erro"
                    self.device_status.set(status_str)
                elif iid == "1.7":
                    self.uptime.set(value)
        except Exception as e:
            print(f"Erro ao processar notificação: {e}")
            
    def set_beacon_rate(self):
        """Define a taxa de beacon"""
        try:
            rate = float(self.beacon_rate.get())
            if rate >= 0:
                message, error = self.send_request("S", ["1.3"], [str(rate)])
                if error != "0" or "0" not in message.get('error_list', []):
                    messagebox.showerror("Erro", "Falha ao configurar taxa de beacon")
            else:
                messagebox.showerror("Erro", "Taxa de beacon deve ser não-negativa")
        except ValueError:
            messagebox.showerror("Erro", "Taxa de beacon inválida")

    def set_light(self):
        """Define intensidade da luz"""
        try:
            value = int(self.luz_scale.get())
            message, error = self.send_request("S", ["3.3.1"], [str(value)])
            if error != "0" or "0" not in message.get('error_list', []):
                messagebox.showerror("Erro", "Erro ao ajustar luz")
        except Exception as e:
            messagebox.showerror("Erro", f"Erro ao controlar luz: {e}")

    def set_temperature(self):
        """Define temperatura"""
        try:
            value = int(self.temp_scale.get())
            message, error = self.send_request("S", ["3.3.2"], [str(value)])
            if error != "0" or "0" not in message.get('error_list', []):
                messagebox.showerror("Erro", "Erro ao ajustar temperatura")
        except Exception as e:
            messagebox.showerror("Erro", f"Erro ao controlar temperatura: {e}")

    def reset_device(self):
        """Envia comando de reset para o dispositivo"""
        if messagebox.askyesno("Reset", "Deseja realmente resetar o dispositivo?"):
            message, error = self.send_request("S", ["1.10"], ["1"])
            if error != "0" or "0" not in message.get('error_list', []):
                messagebox.showerror("Erro", "Falha ao resetar dispositivo")

if __name__ == "__main__":
    root = tk.Tk()
    app = LSNMPvSManagerGUI(root)
    root.mainloop()