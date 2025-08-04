import socket
import threading
import time
import math
import random
from datetime import datetime
from security import LSNMPvSSecure

from utils import (
    LSNMPvSMessage,
    LSNMPvSTypes, 
    LSNMPvSValidator, 
    LSNMPvSMessageCache, 
    IIDHandler, 
    NotificationManager, 
    ErrorCodes
)

class DeviceGroup:
    """Implementa a estrutura 1 (device) da L-MIBvS"""
    def __init__(self):
        self._id = "DEVICE_001"               # 1.1 - Tag identificando o dispositivo
        self._type = "Lights & A/C"           # 1.2 - Descrição do tipo de dispositivo
        self._n_sensors = 2                   # 1.4 - Número de sensores na tabela sensors
        self._n_actuators = 2                 # 1.5 - Número de atuadores na tabela actuators
        self._last_update = time.time()       # 1.8 - Data e hora da última atualização
        self._operational_status = 1          # 1.9 - Estado operacional
        self._start_time = time.time()        # 1.7 - Cálculo do uptime

        self._beacon_rate = 5                 # 1.3 - Taxa de notificações em segundos
        self._date_time = time.time()         # 1.6 - Data e hora do sistema
        self._reset = 0                       # 1.10 - Flag de reset

    def update_operational_status(self, new_status):
        """
        Atualiza o estado operacional com validações
        
        Possíveis estados:
        0: Standby
        1: Normal
        2 ou maior: Estado de erro
        """
        if isinstance(new_status, int):
            self._operational_status = new_status
            self._last_update = time.time()
            
            if new_status >= 2:
                print(f"Dispositivo entrou em estado de erro: {new_status}")
            
            return True
        return False

    def perform_reset(self):
        """
        Executa reset com procedimento detalhado
        """
        if self._reset == 1:
            print("Iniciando procedimento de reset...")
            
            # Reinicia contadores e estados
            self._start_time = time.time()
            self._operational_status = 1  # Volta ao estado normal
            
            # Resetaconfigurações específicas
            self._beacon_rate = 5 
            
            # Notifica reset
            self._last_update = time.time()
            self._reset = 0
            
            print("Reset concluído com sucesso.")
            return True
        return False

    def get_value(self, object_id):
        """Obtém valor de um objeto"""
        if object_id == 1: return self._id
        elif object_id == 2: return self._type
        elif object_id == 3: return str(self._beacon_rate)
        elif object_id == 4: return str(self._n_sensors)
        elif object_id == 5: return str(self._n_actuators)
        elif object_id == 7: return self.get_uptime()
        elif object_id == 9: return str(self._operational_status)
        elif object_id == 10: return str(self._reset)
        return None

    @property
    def id(self): return self._id
    @property
    def type(self): return self._type
    @property
    def n_sensors(self): return self._n_sensors
    @property
    def n_actuators(self): return self._n_actuators
    @property
    def last_update(self): return self._last_update
    @property
    def operational_status(self): return self._operational_status
    @property
    def start_time(self): return self._start_time

    @property
    def beacon_rate(self):
        """1.3 - Taxa de notificações em segundos (read-write)"""
        return self._beacon_rate

    @beacon_rate.setter
    def beacon_rate(self, value):
        """Atualiza taxa de beacon com validação"""
        try:
            rate = float(value)
            if rate >= 0:
                self._beacon_rate = rate
                self._last_update = time.time()
                return True
        except ValueError:
            pass
        return False

    @property
    def date_time(self):
        """1.6 - Data e hora do sistema (read-write)"""
        return self._date_time

    @date_time.setter
    def date_time(self, value):
        """Atualiza data e hora do sistema"""
        try:
            self._date_time = float(value)
            self._last_update = time.time()
            return True
        except ValueError:
            return False

    @property
    def reset(self):
        """1.10 - Flag de reset (read-write)"""
        return self._reset

    @reset.setter
    def reset(self, value):
        """Atualiza flag de reset"""
        try:
            reset_val = int(value)
            if reset_val in [0, 1]:
                self._reset = reset_val
                self._last_update = time.time()
                if reset_val == 1:
                    self.perform_reset()
                return True
        except ValueError:
            pass
        return False

    def get_uptime(self):
        """1.7 - Calcula uptime do dispositivo (read-only)"""
        uptime = time.time() - self._start_time
        days = int(uptime // 86400)
        hours = int((uptime % 86400) // 3600)
        mins = int((uptime % 3600) // 60)
        secs = int(uptime % 60)
        ms = int((uptime * 1000) % 1000)
        return f"{days}:{hours}:{mins}:{secs}:{ms}"
    
class SensorsTable:
    """Implementa a estrutura 2 (sensors) da L-MIBvS"""
    def __init__(self):
        self._sensors = {
            1: {  # Sensor de Luz
                'id': 'LIGHT_001',        # 2.1
                'type': 'Light',          # 2.2
                'status': 70.0,           # 2.3
                'min_value': 0.0,         # 2.4
                'max_value': 100.0,       # 2.5
                'last_sampling': time.time()  # 2.6
            },
            2: {  # Sensor de Temperatura
                'id': 'TEMP_001',
                'type': 'Temperature',
                'status': 22.0,
                'min_value': 0.0,
                'max_value': 40.0,
                'last_sampling': time.time()
            }
        }

    def get_sensor_count(self):
        """Retorna o número total de sensores"""
        return len(self._sensors)

    def get_sensor_value(self, index, object_id):
        """
        Obtém valor de um objeto do sensor
        
        Args:
            index: índice do sensor (1 a N)
            object_id: ID do objeto (1 a 6)
            
        Returns:
            valor do objeto ou None se inválido
        """
        try:
            sensor = self._sensors.get(index)
            if not sensor:
                return None

            if object_id == 1:
                return sensor['id']           # String
            elif object_id == 2:
                return sensor['type']         # String
            elif object_id == 3:
                return f"{sensor['status']:.2f}"  # Int
            elif object_id == 4:
                return str(sensor['min_value'])    # Int
            elif object_id == 5:
                return str(sensor['max_value'])    # Int
            
            elif object_id == 6:
                # Calcula tempo decorrido
                elapsed = time.time() - sensor['last_sampling']
                days = int(elapsed // 86400)
                hours = int((elapsed % 86400) // 3600)
                mins = int((elapsed % 3600) // 60)
                secs = int(elapsed % 60)
                ms = int((elapsed * 1000) % 1000)
                return f"{days}:{hours}:{mins}:{secs}:{ms}"  # Timestamp
            
            return None
            
        except Exception as e:
            print(f"Erro ao obter valor do sensor: {e}")
            return None

    def update_sensor(self, sensor_id, new_value):
        """
        Atualiza o valor de um sensor
        
        Args:
            sensor_id: ID do sensor a atualizar
            new_value: novo valor da leitura
            
        Returns:
            bool indicando sucesso da operação
        """
        try:
            if sensor_id not in self._sensors:
                return False

            sensor = self._sensors[sensor_id]
            
            # Valida limites
            new_value = float(new_value)
            if not (sensor['min_value'] <= new_value <= sensor['max_value']):
                new_value = max(sensor['min_value'], min(new_value, sensor['max_value']))

            # Atualiza valor e timestamp
            sensor['status'] = new_value
            sensor['last_sampling'] = time.time()
            return True

        except ValueError:
            return False
        except Exception as e:
            print(f"Erro ao atualizar sensor: {e}")
            return False

class ActuatorsTable:
    """Implementa a estrutura 3 (actuators) da L-MIBvS"""
    def __init__(self):
        self._actuators = {
            1: {  # Controlo de Luz
                'id': 'LIGHT_CTRL_001',    # 3.1 
                'type': 'Light',           # 3.2 
                'status': 50.0,            # 3.3 
                'min_value': 0.0,          # 3.4
                'max_value': 100.0,        # 3.5
                'last_control': time.time() # 3.6 
            },
            2: {  # Controlo de Temperatura
                'id': 'AC_CTRL_001',
                'type': 'Temperature',
                'status': 22.0,
                'min_value': 16.0,
                'max_value': 30.0,
                'last_control': time.time()
            }
        }

    def get_actuator_count(self):
        """Retorna o número total de atuadores"""
        return len(self._actuators)

    def get_actuator_value(self, index, object_id):
        """
        Obtém valor de um objeto do atuador
        
        Args:
            index: índice do atuador (1 a N)
            object_id: ID do objeto (1 a 6)
            
        Returns:
            valor do objeto ou None se inválido
        """
        try:
            actuator = self._actuators.get(index)
            if not actuator:
                return None

            if object_id == 1:
                return actuator['id']            # String 
            elif object_id == 2:
                return actuator['type']          # String 
            elif object_id == 3:
                return f"{actuator['status']:.2f}"   # Int
            elif object_id == 4:
                return str(actuator['min_value'])     # Int
            elif object_id == 5:
                return str(actuator['max_value'])     # Int
            elif object_id == 6:
                elapsed = time.time() - actuator['last_control']
                days = int(elapsed // 86400)
                hours = int((elapsed % 86400) // 3600)
                mins = int((elapsed % 3600) // 60)
                secs = int(elapsed % 60)
                ms = int((elapsed * 1000) % 1000)
                return f"{days}:{hours}:{mins}:{secs}:{ms}"  # Timestamp 
            
            return None
            
        except Exception as e:
            print(f"Erro ao obter valor do atuador: {e}")
            return None

    def update_actuator(self, actuator_id, new_value):
        """
        Atualiza o valor de um atuador
        
        Args:
            actuator_id: ID do atuador a atualizar
            new_value: novo valor para configuração
            
        Returns:
            bool indicando sucesso da operação
        """
        try:
            if actuator_id not in self._actuators:
                return False

            actuator = self._actuators[actuator_id]
            
            # Valida valor
            new_value = float(new_value)
            if not (actuator['min_value'] <= new_value <= actuator['max_value']):
                return False

            # Atualiza valor e timestamp
            actuator['status'] = new_value
            actuator['last_control'] = time.time()
            return True

        except ValueError:
            return False
        except Exception as e:
            print(f"Erro ao atualizar atuador: {e}")
            return False
        
class BeaconManager:
    """Gere o envio de notificações beacon"""
    def __init__(self, agent):
        self.agent = agent
        self.beacon_thread = None
        self.should_run = False
        self.lock = threading.Lock()
        
    def start(self):
        """Inicia o thread de beacons"""
        with self.lock:
            if not self.should_run:
                self.should_run = True
                self.beacon_thread = threading.Thread(target=self._beacon_loop, daemon=True)
                self.beacon_thread.start()
                print("Beacon manager iniciado")
    
    def stop(self):
        """Para o thread de beacons"""
        with self.lock:
            self.should_run = False
            if self.beacon_thread:
                self.beacon_thread.join(timeout=1)
                self.beacon_thread = None
                print("Beacon manager parado")
    
    def update_rate(self, new_rate):
        """Atualiza a taxa de envio de beacons"""
        print(f"Atualizando taxa de beacon para {new_rate}")
        if new_rate == 0:
            self.stop()
        else:
            self.start()
    
    def _beacon_loop(self):
        """Loop principal de envio de beacons"""
        last_send = 0
        while self.should_run:
            try:
                current_time = time.time()
                beacon_rate = self.agent.device.beacon_rate
                
                if beacon_rate > 0 and (current_time - last_send) >= beacon_rate:
                    self.agent.send_notification()
                    last_send = current_time
                
                time.sleep(0.1)
            except Exception as e:
                print(f"Erro no beacon loop: {e}")

class LSNMPvSAgent:
    def __init__(self, host="127.0.0.1", port=16100, broadcast_port=16101):
        self.host = host
        self.port = port
        self.broadcast_port = broadcast_port
        
        # Inicializa componentes da MIB
        self.device = DeviceGroup()
        self.sensors = SensorsTable()
        self.actuators = ActuatorsTable()
        
        # Inicializa gestores
        self.iid_handler = IIDHandler()
        self.validator = LSNMPvSValidator()
        self.notification_manager = NotificationManager(self.device, self.sensors, self.actuators)
        self.beacon_manager = BeaconManager(self)

        # Inicializa segurança
        self.security = LSNMPvSSecure()

        # Inicializa sockets
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((self.host, self.port))
        
        self.notify_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.notify_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    def simulate_sensors(self):
        """Simula mudanças nos valores dos sensores com mais realismo"""
        try:
            # Tempo do dia influencia luz de forma mais realista
            hora_atual = datetime.now().hour
            
            # Simulação de luz 
            if 6 <= hora_atual < 18:  # Período diurno
                base_light = 50 + 30 * math.sin((hora_atual - 6) * math.pi / 12)
            else:  # Período noturno
                base_light = random.uniform(0, 10)
            
            noise_light = random.uniform(-5, 5)
            current_light = self.sensors._sensors[1]['status']
            target_light = base_light + noise_light
            
            # Suavização da transição
            new_light = current_light + (target_light - current_light) * 0.2
            new_light = max(0, min(100, new_light)) 
            
            self.sensors.update_sensor(1, new_light)

            # Simulação de temperatura com inércia térmica e influência do ar condicionado
            current_temp = self.sensors._sensors[2]['status']
            ac_temp = self.actuators._actuators[2]['status']
            
            # Temperatura ambiente muda lentamente
            ambient_variation = random.uniform(-0.1, 0.1)
            ac_effect = (ac_temp - current_temp) * 0.05
            
            new_temp = current_temp + ac_effect + ambient_variation
            new_temp = max(0, min(40, new_temp))  
            
            self.sensors.update_sensor(2, new_temp)

            time.sleep(1)  # Intervalo entre simulações
            
        except Exception as e:
            print(f"Erro na simulação de sensores: {e}")
            self.device.update_operational_status(2)  
            
    def debug_message(self, title, message):
        """
        Log detalhado de mensagens
        
        Args:
            title (str): Título do log
            message (str): Mensagem detalhada
        """
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"\n[{timestamp}] {title}:")
        print("-" * 50)
        parts = message.split("|")
        
        if len(parts) >= 7:
            # Decodifica os campos para exibição formatada
            msg_type = parts[1]

            # Decodifica timestamp
            _, timestamp_data = LSNMPvSTypes.decode_value(parts[2])
            if timestamp_data:
                if len(timestamp_data) == 7: 
                    formatted_ts = f"{timestamp_data['day']:02d}:{timestamp_data['month']:02d}:{timestamp_data['year']}:"
                    formatted_ts += f"{timestamp_data['hours']:02d}:{timestamp_data['mins']:02d}:"
                    formatted_ts += f"{timestamp_data['secs']:02d}:{timestamp_data['ms']:03d}"
                else:  # Uptime
                    formatted_ts = f"{timestamp_data['days']}:{timestamp_data['hours']}:"
                    formatted_ts += f"{timestamp_data['mins']}:{timestamp_data['secs']}:{timestamp_data['ms']}"
            
            # Decodifica message_id
            _, message_id = LSNMPvSTypes.decode_value(parts[3])
            
            # Decodifica IID List
            _, iid_list = LSNMPvSTypes.decode_value(parts[4])
            
            # Decodifica Value List
            _, value_list = LSNMPvSTypes.decode_value(parts[5])
            
            # Decodifica Error List
            _, error_list = LSNMPvSTypes.decode_value(parts[6])
            
            # Exibe formatado para leitura
            print("Mensagem formatada:")
            print(f"Tag: {parts[0]}")
            print(f"Type: {msg_type}")
            print(f"Timestamp: {formatted_ts}")
            print(f"Message ID: {message_id}")
            print(f"IID List: {iid_list}")
            print(f"Value List: {value_list}")
            print(f"Error List: {error_list}")
            print("-" * 50)
            
            # Exibe a mensagem raw com \0
            print("Mensagem:")
            raw_msg = message.replace("|", "\\0|")  
            raw_msg = raw_msg.replace("\0", "\\0")  
            print(raw_msg)
            print("-" * 50)
        
        else:
            print("Mensagem inválida - número insuficiente de campos")
            print("-" * 50)

    def handle_get(self, iid):
        """Processa pedidos GET com validação rigorosa"""
        print(f"\nProcessando GET para IID: {iid}")
        
        # Valida formato do IID
        valid, msg = self.validator.validate_iid(iid)
        if not valid:
            print(f"IID inválido: {msg}")
            return None

        try:
            # Parse do IID
            structure, object_id, index1, index2 = self.iid_handler.parse_iid(iid)
            print(f"Structure: {structure}, Object: {object_id}, Index1: {index1}, Index2: {index2}")

            # Caso Object = 0
            if object_id == 0:
                return self.iid_handler.handle_object_zero(structure, 
                    self.sensors if structure == 2 else self.actuators)

            # Caso primeiro índice = 0
            if index1 == 0:
                return self.iid_handler.handle_index_zero(structure, object_id,
                    self.sensors if structure == 2 else self.actuators)

            # Caso dois índices
            if index1 is not None and index2 is not None:
                if index1 == 0 and index2 == 0:
                    return self.iid_handler.handle_double_zero(structure, object_id,
                        self.sensors if structure == 2 else self.actuators)
                return self.iid_handler.handle_dual_indices(structure, object_id, index1, index2,
                    self.sensors if structure == 2 else self.actuators)

            # Casos normais
            if structure == 1:
                return self.device.get_value(object_id)
            elif structure == 2:
                return self.sensors.get_sensor_value(index1 or 1, object_id)
            elif structure == 3:
                return self.actuators.get_actuator_value(index1 or 1, object_id)

            return None

        except Exception as e:
            print(f"Erro em handle_get: {e}")
            self.device.update_operational_status(2)
            return None

    def handle_set(self, iid, value):
        """Processa pedidos SET com validação rigorosa"""
        print(f"\nProcessando SET - IID: {iid}, Valor: {value}")
        
        # Valida formato do IID
        valid, msg = self.validator.validate_iid(iid)
        if not valid:
            print(f"IID inválido: {msg}")
            return False

        # Valida valor para o IID
        valid, msg = self.validator.validate_value_for_iid(iid, value)
        if not valid:
            print(f"Valor inválido: {msg}")
            return False

        try:
            structure, object_id, index1, _ = self.iid_handler.parse_iid(iid)

            # Device Group
            if structure == 1:
                if object_id == 3:  # beacon_rate
                    result = self.device.beacon_rate = float(value)
                    if result:
                        self.beacon_manager.update_rate(float(value))
                    return result
                elif object_id == 10:  
                    self.device.reset = int(value)  
                    return self.device.reset == int(value)  
                return False

            # Actuators (apenas structure 3 permite SET)
            elif structure == 3 and object_id == 3:
                return self.actuators.update_actuator(index1 or 1, value)

            return False

        except Exception as e:
            print(f"Erro em handle_set: {e}")
            self.device.update_operational_status(2)
            return False
        
    def send_notification(self):
        """Envia uma notificação com validação rigorosa"""
        try:
            if not self.notification_manager.should_send_notification():
                return

            notification_data = self.notification_manager.prepare_notification()
            msg = LSNMPvSMessage.create_message(
                "N", 
                notification_data['iids'],
                notification_data['values']
            )
            
            if msg:
                # Envia notificação segura
                secure_msg = self.security.secure_message(msg)
                self.notify_sock.sendto(secure_msg, ("255.255.255.255", self.broadcast_port))
                self.notification_manager.update_notification_time()
                print("Notificação enviada com sucesso")
            
        except Exception as e:
            print(f"Erro ao enviar notificação: {e}")
            self.device.update_operational_status(2)

    def run(self):
        """Loop principal do agente com validações melhoradas"""
        print(f"Agente L-SNMPvS iniciado em {self.host}:{self.port}")
        print("Aguardando interação do gestor...")

        # Iniciar threads
        threading.Thread(target=self.simulate_sensors, daemon=True).start()
        self.beacon_manager.start()

        while True:
            try:
                # Recebe mensagem segura
                data, addr = self.sock.recvfrom(2048)  
                
                # Processa mensagem segura
                decrypted = self.security.unsecure_message(data)
                if not decrypted:
                    print("Erro: Mensagem não autenticada ou corrompida")
                    continue
                    
                received = decrypted.decode()
                self.debug_message("Mensagem Recebida", received)

                # Parse e validação inicial
                message, error = LSNMPvSMessage.parse_message(received)
                if error != ErrorCodes.NO_ERROR:
                    print(f"Erro na mensagem: {error}")
                    response = LSNMPvSMessage.create_message("R", error_list=[error])
                    secure_response = self.security.secure_message(response)
                    self.sock.sendto(secure_response, addr)
                    continue

                # Verifica duplicata
                if self.notification_manager.check_duplicate_message(message['message_id']):
                    response = LSNMPvSMessage.create_message("R", error_list=[ErrorCodes.DUPLICATE_MESSAGE])
                    secure_response = self.security.secure_message(response)
                    self.sock.sendto(secure_response, addr)
                    continue

                response = None
                success = False

                # Processa GET
                if message['type'] == "G":
                    print("\nProcessando GET request")
                    values = []
                    iids = message['iid_list']
                    
                    for iid in iids:
                        value = self.handle_get(iid)
                        if value is not None:
                            values.append(value)
                        else:
                            break
                    
                    if len(values) == len(iids):
                        print(f"GET bem sucedido. IIDs: {iids}, Valores: {values}")
                        response = LSNMPvSMessage.create_message("R", iids, values)
                        success = True
                    else:
                        response = LSNMPvSMessage.create_message("R", error_list=[ErrorCodes.INVALID_IID])

                # Processa SET
                elif message['type'] == "S":
                    print("\nProcessando SET request")
                    success = True
                    new_values = []
                    
                    # Valida correspondência entre IIDs e valores
                    valid, msg = self.validator.validate_lists(
                        message['iid_list'], 
                        message['value_list']
                    )
                    
                    if not valid:
                        print(f"Erro de validação: {msg}")
                        response = LSNMPvSMessage.create_message("R", error_list=[ErrorCodes.IID_VALUE_MISMATCH])
                        success = False
                    else:
                        for iid, val in zip(message['iid_list'], message['value_list']):
                            if self.handle_set(iid, val):
                                new_values.append(val)
                            else:
                                success = False
                                break
                    
                    if success:
                        response = LSNMPvSMessage.create_message(
                            "R", 
                            message['iid_list'],
                            new_values
                        )
                    else:
                        response = LSNMPvSMessage.create_message("R", error_list=[ErrorCodes.UNSUPPORTED_VALUE])

                # Envia resposta segura
                if response:
                    self.debug_message("Enviando Resposta", response)
                    secure_response = self.security.secure_message(response)
                    self.sock.sendto(secure_response, addr)
                    
                    # Envia notificação após SET bem-sucedido
                    if message['type'] == "S" and success:
                        self.send_notification()

            except Exception as e:
                print(f"Erro no processamento: {e}")
                self.device.update_operational_status(2)

if __name__ == "__main__":
    agent = LSNMPvSAgent()
    try:
        agent.run()
    except KeyboardInterrupt:
        print("\nEncerrando o agente...")
    except Exception as e:
        print(f"Erro fatal: {e}")
    finally:
        agent.beacon_manager.stop()