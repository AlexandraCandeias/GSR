import socket
import threading
import time
from security import LSNMPvSSecure

from utils import (
    LSNMPvSMessage, 
    LSNMPvSValidator, 
    LSNMPvSMessageCache, 
    IIDHandler, 
    ErrorCodes
)

class LSNMPvSManager:
    def __init__(self):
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

        # Socket para comunicação normal
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(self.TIMEOUT)

        # Socket para notificações
        self.notify_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.notify_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.notify_sock.bind(("", self.BROADCAST_PORT))

    def receive_notifications(self):
        """Recebe notificações broadcast do agente"""
        while True:
            try:
                data, _ = self.notify_sock.recvfrom(2048)  
                
                # Processa notificação segura
                decrypted = self.security.unsecure_message(data)
                if not decrypted:
                    continue
                    
                message, error = LSNMPvSMessage.parse_message(decrypted.decode())
                
                if error == ErrorCodes.NO_ERROR and message['type'] == "N":
                    # Verifica duplicata
                    if self.message_cache.check_duplicate(message['message_id']):
                        continue

                    print("\nNotificação recebida:")
                    print("-" * 50)
                    for iid, value in zip(message['iid_list'], message['value_list']):
                        if iid == "2.3.1":
                            print(f"Luz: {value}%")
                        elif iid == "2.3.2":
                            print(f"Temperatura: {value}°C")
                        elif iid == "1.9":
                            status = int(value)
                            status_str = "Standby" if status == 0 else "Normal" if status == 1 else "Erro"
                            print(f"Estado: {status_str}")
                        elif iid == "1.7":
                            print(f"Uptime: {value}")
                    print("-" * 50)
                    print("Menu> ", end='', flush=True)
            except Exception as e:
                print(f"\nErro ao receber notificação: {e}")

    def send_request(self, msg_type, iid_list, value_list=None):
        """Envia pedido ao agente com validação rigorosa"""
        try:
            # Valida IIDs
            for iid in iid_list:
                valid, msg = self.validator.validate_iid(iid)
                if not valid:
                    print(f"IID inválido ({iid}): {msg}")
                    return None, ErrorCodes.INVALID_IID

            # Se for SET, valida valores
            if msg_type == "S":
                valid, msg = self.validator.validate_lists(iid_list, value_list)
                if not valid:
                    print(f"Erro de validação: {msg}")
                    return None, ErrorCodes.IID_VALUE_MISMATCH

            # Cria mensagem
            msg = LSNMPvSMessage.create_message(msg_type, iid_list, value_list)
            if not msg:
                return None, ErrorCodes.DECODING_ERROR

            print(f"\nEnviando requisição: {msg_type}")
            print(f"IIDs: {iid_list}")
            print(f"Valores: {value_list if value_list else 'N/A'}")
            
            # Envia mensagem segura
            secure_msg = self.security.secure_message(msg)
            self.sock.sendto(secure_msg, (self.AGENT_HOST, self.AGENT_PORT))
            
            # Aguarda resposta
            data, _ = self.sock.recvfrom(2048) 
            
            # Processa resposta segura
            decrypted = self.security.unsecure_message(data)
            if not decrypted:
                return None, ErrorCodes.DECODING_ERROR
                
            message, error = LSNMPvSMessage.parse_message(decrypted.decode())
            
            print(f"Resposta recebida - Erro: {error}")
            if error == ErrorCodes.NO_ERROR and message:
                print(f"Valores recebidos: {message.get('value_list', [])}")
            
            return message, error
            
        except socket.timeout:
            print("Timeout - Agente não respondeu")
            return None, ErrorCodes.DECODING_ERROR
        except Exception as e:
            print(f"Erro na comunicação: {e}")
            return None, ErrorCodes.DECODING_ERROR

    def get_device_info(self):
        """Obtém informações do dispositivo"""
        try:
            print("\nConsultando informações do dispositivo...")
            
            # IIDs conforme L-MIBvS
            iids = ["1.1", "1.2", "1.3", "1.4", "1.5", "1.7", "1.9"]
            message, error = self.send_request("G", iids)
            
            if error == ErrorCodes.NO_ERROR and message and message.get('value_list'):
                values = message['value_list']
                if len(values) >= 7:
                    print(f"ID: {values[0]}")
                    print(f"Tipo: {values[1]}")
                    print(f"Taxa de notificações: {values[2]} segundos")
                    print(f"Número de sensores: {values[3]}")
                    print(f"Número de atuadores: {values[4]}")
                    print(f"Uptime: {values[5]}")
                    
                    status = int(values[6])
                    status_str = "Standby" if status == 0 else "Normal" if status == 1 else "Erro"
                    print(f"Estado: {status_str}")
                else:
                    print("Resposta incompleta do dispositivo")
            else:
                print("Erro ao obter informações do dispositivo")
        
        except Exception as e:
            print(f"Erro ao obter informações: {e}")

    def consultar_estados(self):
        """Consulta estado dos sensores e atuadores"""
        try:
            print("\nConsultando estados do sistema...")
            
            # Sensores
            message, error = self.send_request("G", ["2.3.1", "2.3.2"])
            if error == ErrorCodes.NO_ERROR and message and message.get('value_list'):
                values = message['value_list']
                if len(values) >= 2:
                    print("\nSensores:")
                    print(f"Luz: {values[0]}%")
                    print(f"Temperatura: {values[1]}°C")
                else:
                    print("Resposta incompleta dos sensores")
            else:
                print("Erro ao consultar sensores")
            
            # Atuadores
            message, error = self.send_request("G", ["3.3.1", "3.3.2"])
            if error == ErrorCodes.NO_ERROR and message and message.get('value_list'):
                values = message['value_list']
                if len(values) >= 2:
                    print("\nAtuadores:")
                    print(f"Luz configurada para: {values[0]}%")
                    print(f"Temperatura configurada para: {values[1]}°C")
                else:
                    print("Resposta incompleta dos atuadores")
            else:
                print("Erro ao consultar atuadores")

        except Exception as e:
            print(f"Erro ao consultar estados: {e}")

    def controlar_luz(self):
        """Controla a intensidade da luz"""
        try:
            # Mostra estado atual
            message, error = self.send_request("G", ["3.3.1"])
            if error == ErrorCodes.NO_ERROR and message and message.get('value_list'):
                print(f"\nIntensidade atual da luz: {message['value_list'][0]}%")
            
            valor = input("Digite a nova intensidade da luz (0-100%): ")
            valor = valor.replace('%', '').strip()
            
            try:
                intensidade = float(valor)
                
                if 0 <= intensidade <= 100:
                    message, error = self.send_request("S", ["3.3.1"], [str(intensidade)])
                    if error == ErrorCodes.NO_ERROR:
                        print("Intensidade da luz atualizada com sucesso")
                    else:
                        print(f"Erro ao atualizar a luz: {ErrorCodes.get_error_description(error)}")
                else:
                    print("Erro: Valor deve estar entre 0 e 100")
            except ValueError:
                print("Erro: Valor inválido")
        except Exception as e:
            print(f"Erro ao controlar luz: {e}")

    def controlar_temperatura(self):
        """Controla a temperatura do ar condicionado"""
        try:
            # Mostra estado atual
            message, error = self.send_request("G", ["3.3.2"])
            if error == ErrorCodes.NO_ERROR and message and message.get('value_list'):
                print(f"\nTemperatura atual: {message['value_list'][0]}°C")
            
            valor = input("Digite a nova temperatura desejada (16-30°C): ")
            valor = valor.replace('°C', '').strip()
            
            try:
                temperatura = float(valor)
                
                if 16 <= temperatura <= 30:
                    message, error = self.send_request("S", ["3.3.2"], [str(temperatura)])
                    if error == ErrorCodes.NO_ERROR:
                        print("Temperatura configurada com sucesso")
                    else:
                        print(f"Erro ao configurar temperatura: {ErrorCodes.get_error_description(error)}")
                else:
                    print("Erro: Temperatura deve estar entre 16 e 30°C")
            except ValueError:
                print("Erro: Valor inválido")
        except Exception as e:
            print(f"Erro ao controlar temperatura: {e}")

    def configurar_beacon_rate(self):
        """Configura a taxa de notificações"""
        try:
            # Mostra taxa atual
            message, error = self.send_request("G", ["1.3"])
            if error == ErrorCodes.NO_ERROR and message and message.get('value_list'):
                print(f"\nTaxa atual de notificações: {message['value_list'][0]} segundos")
            
            valor = input("Digite a nova taxa de notificações (segundos, 0 para desativar): ")
            
            try:
                rate = float(valor)
                
                if rate >= 0:
                    message, error = self.send_request("S", ["1.3"], [str(rate)])
                    if error == ErrorCodes.NO_ERROR:
                        print("Taxa de notificações atualizada com sucesso")
                    else:
                        print(f"Erro ao atualizar taxa de notificações: {ErrorCodes.get_error_description(error)}")
                else:
                    print("Erro: Taxa deve ser maior ou igual a 0")
            except ValueError:
                print("Erro: Valor inválido")
        except Exception as e:
            print(f"Erro ao configurar beacon rate: {e}")

    def run(self):
        """Loop principal do gestor"""
        print("Gestor L-SNMPvS")
        print("===============")

        # Inicia thread para receber notificações
        threading.Thread(target=self.receive_notifications, daemon=True).start()

        while True:
            try:
                print("\nOpções:")
                print("1 - Informações do dispositivo")
                print("2 - Consultar estados")
                print("3 - Controlar luz")
                print("4 - Controlar temperatura")
                print("5 - Configurar taxa de notificações")
                print("6 - Sair")

                opcao = input("\nMenu> ")

                if opcao == "1":
                    self.get_device_info()
                elif opcao == "2":
                    self.consultar_estados()
                elif opcao == "3":
                    self.controlar_luz()
                elif opcao == "4":
                    self.controlar_temperatura()
                elif opcao == "5":
                    self.configurar_beacon_rate()
                elif opcao == "6":
                    print("Encerrando...")
                    break
                else:
                    print("Opção inválida")

            except KeyboardInterrupt:
                print("\nEncerrando...")
                break
            except Exception as e:
                print(f"Erro: {e}")

if __name__ == "__main__":
    manager = LSNMPvSManager()
    manager.run()