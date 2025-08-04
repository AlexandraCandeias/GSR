import time
import random
from datetime import datetime
from security import LSNMPvSSecure 

class ErrorCodes:
    """Códigos de erro definidos para o protocolo L-SNMPvS"""
    NO_ERROR = "0"
    DECODING_ERROR = "1"
    TAG_ERROR = "2"
    MESSAGE_TYPE_ERROR = "3"
    DUPLICATE_MESSAGE = "4"
    INVALID_IID = "5"
    INVALID_VALUE_TYPE = "6"
    UNSUPPORTED_VALUE = "7"
    IID_VALUE_MISMATCH = "8"

    @classmethod
    def get_error_description(cls, error_code):
        """Obtém descrição textual de um código de erro"""
        error_descriptions = {
            cls.NO_ERROR: "Sem erros",
            cls.DECODING_ERROR: "Erro na decodificação da mensagem",
            cls.TAG_ERROR: "Erro na tag do protocolo",
            cls.MESSAGE_TYPE_ERROR: "Tipo de mensagem desconhecido",
            cls.DUPLICATE_MESSAGE: "Mensagem duplicada",
            cls.INVALID_IID: "IID inválido ou desconhecido",
            cls.INVALID_VALUE_TYPE: "Tipo de valor desconhecido",
            cls.UNSUPPORTED_VALUE: "Valor não suportado",
            cls.IID_VALUE_MISMATCH: "Lista de valores não corresponde à lista de IIDs"
        }
        return error_descriptions.get(error_code, "Erro desconhecido")

class LSNMPvSTypes:
    """Tipos de dados suportados pelo L-SNMPvS"""
    INTEGER = 'I'
    TIMESTAMP = 'T'
    STRING = 'S'
    IID = 'D'

    @staticmethod
    def encode_integer(value):
        """
        Codifica um valor inteiro.
        Data-Type | Length | Value
        Exemplo: I\0 1\0 123\0
        """
        try:
            # Validação do valor
            value = int(value)
            if abs(value) > (2**64 - 1):
                raise ValueError("Valor excede o limite de 64 bits")
            
            # Codifica cada parte
            data_type = f"{LSNMPvSTypes.INTEGER}\0"
            length = f"1\0"  
            value_str = f"{value:+d}\0" if value >= 0 else f"{value}\0"  
            
            return data_type + length + value_str
        except Exception as e:
            print(f"Erro ao codificar inteiro: {e}")
            return None

    @staticmethod
    def encode_timestamp_full(day, month, year, hours, mins, secs, ms):
        """
        Codifica um timestamp completo (7 componentes).
        Data-Type | Length | Value
        Exemplo: T\0 7\0 17\0 02\0 2025\0 09\0 42\0 35\0 123\0
        """
        try:
            # Validações básicas
            if not (1 <= day <= 31 and 1 <= month <= 12 and 
                   0 <= hours <= 23 and 0 <= mins <= 59 and 
                   0 <= secs <= 59 and 0 <= ms <= 999):
                raise ValueError("Valores de data/hora inválidos")

            # Codifica cada parte
            data_type = f"{LSNMPvSTypes.TIMESTAMP}\0"
            length = f"7\0" 
            value = (f"{day:02d}\0{month:02d}\0{year}\0{hours:02d}\0"
                    f"{mins:02d}\0{secs:02d}\0{ms:03d}\0")
            
            return data_type + length + value
        except Exception as e:
            print(f"Erro ao codificar timestamp completo: {e}")
            return None

    @staticmethod
    def encode_timestamp_uptime(days, hours, mins, secs, ms):
        """
        Codifica um timestamp de uptime (5 componentes).
        Data-Type | Length | Value
        Exemplo: T\0 5\0 0\0 0\0 0\0 33\0 894\0
        """
        try:
            # Validações básicas
            if not (days >= 0 and 0 <= hours <= 23 and 
                   0 <= mins <= 59 and 0 <= secs <= 59 and 
                   0 <= ms <= 999):
                raise ValueError("Valores de uptime inválidos")

            # Codifica cada parte
            data_type = f"{LSNMPvSTypes.TIMESTAMP}\0"
            length = f"5\0" 
            value = f"{days}\0{hours}\0{mins}\0{secs}\0{ms}\0"
            
            return data_type + length + value
        except Exception as e:
            print(f"Erro ao codificar timestamp de uptime: {e}")
            return None

    @staticmethod
    def encode_string(value):
        """
        Codifica uma string.
        Data-Type | Length | Value
        Exemplo: S\0 1\0 Hello World\0
        """
        try:
            # Codifica cada parte
            data_type = f"{LSNMPvSTypes.STRING}\0"
            length = f"1\0"  
            value_str = f"{str(value)}\0"
            
            return data_type + length + value_str
        except Exception as e:
            print(f"Erro ao codificar string: {e}")
            return None

    @staticmethod
    def encode_iid(components):
        """
        Codifica um IID.
        Data-Type | Length | Value
        Exemplo para IID 1.2: D\0 2\0 1\0 2\0
        """
        try:
            # Validação do número de componentes
            if not (2 <= len(components) <= 4):
                raise ValueError("IID deve ter entre 2 e 4 componentes")

            # Codifica cada parte
            data_type = f"{LSNMPvSTypes.IID}\0"
            length = f"{len(components)}\0"
            value = "".join(f"{comp}\0" for comp in components)
            
            return data_type + length + value
        except Exception as e:
            print(f"Erro ao codificar IID: {e}")
            return None

    @staticmethod
    def decode_value(encoded_value):
        """
        Decodifica um valor codificado.
        Retoma (tipo, valor) ou (None, None) em caso de erro.
        """
        try:
            parts = encoded_value.split('\0')
            if len(parts) < 3:  # Tipo, length e um valor
                return None, None

            data_type = parts[0]
            length = int(parts[1])
            
            if data_type == LSNMPvSTypes.INTEGER:
                return 'INTEGER', int(parts[2])
                
            elif data_type == LSNMPvSTypes.TIMESTAMP:
                if length == 7:  
                    return 'TIMESTAMP', {
                        'day': int(parts[2]),
                        'month': int(parts[3]),
                        'year': int(parts[4]),
                        'hours': int(parts[5]),
                        'mins': int(parts[6]),
                        'secs': int(parts[7]),
                        'ms': int(parts[8])
                    }
                elif length == 5:  
                    return 'TIMESTAMP', {
                        'days': int(parts[2]),
                        'hours': int(parts[3]),
                        'mins': int(parts[4]),
                        'secs': int(parts[5]),
                        'ms': int(parts[6])
                    }
                    
            elif data_type == LSNMPvSTypes.STRING:
                return 'STRING', parts[2]
                
            elif data_type == LSNMPvSTypes.IID:
                components = [int(p) for p in parts[2:2+length]]
                return 'IID', components

            return None, None
            
        except Exception as e:
            print(f"Erro ao decodificar valor: {e}")
            return None, None


class LSNMPvSValidator:
    """Validação rigorosa de valores e IIDs"""
    
    @staticmethod
    def validate_sensor_value(sensor_type, value, min_value, max_value):
        """
        Valida valor de sensor com regras específicas
        
        Args:
            sensor_type (str): Tipo de sensor ('Light', 'Temperature')
            value (float): Valor a ser validado
            min_value (float): Valor mínimo permitido
            max_value (float): Valor máximo permitido
        
        Returns:
            tuple: (is_valid, error_message)
        """
        try:
            value = float(value)
            
            # Validação de intervalo
            if not (min_value <= value <= max_value):
                return False, f"Valor {value} fora do intervalo [{min_value}, {max_value}]"
            
            # Validações específicas por tipo de sensor
            if sensor_type == 'Light':
                # Luz: 0-100%
                if not (0 <= value <= 100):
                    return False, f"Valor de luz {value} deve estar entre 0 e 100"
            
            elif sensor_type == 'Temperature':
                # Temperatura: Limites razoáveis
                if not (-50 <= value <= 100):
                    return False, f"Valor de temperatura {value} deve estar entre -50 e 100"
            
            return True, "Valor válido"
        
        except (TypeError, ValueError):
            return False, "Valor não é numérico"

    @staticmethod
    def validate_actuator_value(actuator_type, value, min_value, max_value):
        """
        Valida valor de atuador com regras específicas
        
        Args:
            actuator_type (str): Tipo de atuador ('Light', 'Temperature')
            value (float): Valor a ser validado
            min_value (float): Valor mínimo permitido
            max_value (float): Valor máximo permitido
        
        Returns:
            tuple: (is_valid, error_message)
        """
        try:
            value = float(value)
            
            # Validação de intervalo
            if not (min_value <= value <= max_value):
                return False, f"Valor {value} fora do intervalo [{min_value}, {max_value}]"
            
            # Validações específicas por tipo de atuador
            if actuator_type == 'Light':
                # Luz: 0-100%
                if not (0 <= value <= 100):
                    return False, f"Valor de luz {value} deve estar entre 0 e 100"
            
            elif actuator_type == 'Temperature':
                # Temperatura: Limites de controlo
                if not (16 <= value <= 30):
                    return False, f"Valor de temperatura {value} deve estar entre 16 e 30"
            
            return True, "Valor válido"
        
        except (TypeError, ValueError):
            return False, "Valor não é numérico"

    @staticmethod
    def validate_iid(iid):
        """
        Valida um IID conforme especificação.
        Structure.Object[.1st-Index[.2nd-Index]]
        """
        try:
            parts = str(iid).split('.')
            if not (2 <= len(parts) <= 4):
                return False, "IID deve ter 2 a 4 componentes"
                
            # Valida Structure
            structure = int(parts[0])
            if structure not in [1, 2, 3]:
                return False, "Structure deve ser 1, 2 ou 3"
                
            # Valida Object
            object_id = int(parts[1])
            if object_id < 0:
                return False, "Object deve ser não-negativo"
                
            # Valida limites de Object por Structure
            max_objects = {1: 10, 2: 6, 3: 6}
            if object_id > max_objects[structure]:
                return False, f"Object máximo para Structure {structure} é {max_objects[structure]}"
                
            # Valida índices, se presentes
            if len(parts) > 2:
                index1 = int(parts[2])
                if index1 < 0:
                    return False, "Primeiro índice deve ser não-negativo"
                    
                if len(parts) > 3:
                    index2 = int(parts[3])
                    if index2 < 0:
                        return False, "Segundo índice deve ser não-negativo"
                    if index2 < index1:
                        return False, "Segundo índice deve ser maior que o primeiro"
                        
            return True, "IID válido"
            
        except ValueError:
            return False, "IID contém valores inválidos"

    @staticmethod
    def validate_value_for_iid(iid, value):
        """Valida se um valor é válido para um determinado IID"""
        try:
            parts = str(iid).split('.')
            structure = int(parts[0])
            object_id = int(parts[1])
            
            # Device Group (1)
            if structure == 1:
                if object_id == 3: 
                    rate = float(value)
                    return rate >= 0, "Taxa de beacon deve ser não-negativa"
                elif object_id == 10:
                    reset = int(value)
                    return reset in [0, 1], "Reset deve ser 0 ou 1"
                else:
                    return False, "Objeto não permite SET"
                    
            # Sensors Table (2)
            elif structure == 2:
                return False, "Sensores são read-only"
                
            # Actuators Table (3)
            elif structure == 3:
                if object_id == 3:  # status
                    return True, "Valor válido para atuador"
                else:
                    return False, "Objeto não permite SET"
                    
            return False, "IID inválido"
            
        except ValueError:
            return False, "Valor inválido para o tipo do objeto"

    @staticmethod
    def validate_lists(iid_list, value_list):
        """Valida correspondência entre listas de IIDs e valores"""
        if not iid_list and not value_list:
            return True, "Listas vazias válidas"
            
        if len(iid_list) != len(value_list):
            return False, "Listas devem ter o mesmo tamanho"
            
        for iid, value in zip(iid_list, value_list):
            valid, msg = LSNMPvSValidator.validate_iid(iid)
            if not valid:
                return False, f"IID inválido: {msg}"
                
            if value is not None:  # None é válido para GET
                valid, msg = LSNMPvSValidator.validate_value_for_iid(iid, value)
                if not valid:
                    return False, f"Valor inválido: {msg}"
                    
        return True, "Listas válidas"

class LSNMPvSMessageCache:
    """Cache para controle de mensagens duplicadas"""
    def __init__(self, cache_size=1000):
        self.cache_size = cache_size
        self.message_ids = []

    def check_duplicate(self, message_id):
        """Verifica se message_id é duplicado"""
        if message_id in self.message_ids:
            return True
            
        self.message_ids.append(message_id)
        if len(self.message_ids) > self.cache_size:
            self.message_ids.pop(0) 
        return False

class IIDHandler:
    """Manipulador de Identificadores de Instância (IID)"""
    
    def parse_iid(self, iid):
        """
        Analisa um IID em seus componentes.
        
        Args:
            iid (str): Identificador de Instância no formato 'structure.object[.index1[.index2]]'
        
        Returns:
            tuple: (structure, object, index1, index2)
                - structure: inteiro identificando a estrutura (1, 2, 3)
                - object: inteiro identificando o objeto na estrutura
                - index1: primeiro índice (ou None)
                - index2: segundo índice (ou None)
        """
        try:
            # Divide o IID em partes
            parts = [int(p) for p in str(iid).split('.')]
            
            # Validações básicas
            if len(parts) < 2 or len(parts) > 4:
                raise ValueError("IID deve ter 2 a 4 componentes")
            
            # Extrai componentes
            structure = parts[0]
            object_id = parts[1]
            
            # Índices opcionais
            index1 = parts[2] if len(parts) > 2 else None
            index2 = parts[3] if len(parts) > 3 else None
            
            return structure, object_id, index1, index2
        
        except (ValueError, IndexError) as e:
            print(f"Erro ao analisar IID: {e}")
            return None, None, None, None

    def handle_object_zero(self, structure, table):
        """
        Lida com solicitações onde object_id = 0
        
        Args:
            structure (int): Estrutura (2 para sensores, 3 para atuadores)
            table (SensorsTable ou ActuatorsTable): Tabela a ser consultada
        
        Returns:
            int: Número de objetos/colunas na tabela
        """
        try:
            # Para sensores ou atuadores, retoma o número de objetos
            return table.get_sensor_count() if hasattr(table, 'get_sensor_count') else table.get_actuator_count()
        except Exception as e:
            print(f"Erro ao processar object zero: {e}")
            return None

    def handle_index_zero(self, structure, object_id, table):
        """
        Lida com solicitações onde o primeiro índice = 0
        
        Args:
            structure (int): Estrutura (2 para sensores, 3 para atuadores)
            object_id (int): ID do objeto a ser consultado
            table (SensorsTable ou ActuatorsTable): Tabela a ser consultada
        
        Returns:
            int: Número total de instâncias
        """
        try:
            # Retoma o número total de instâncias deste objeto
            count_method = table.get_sensor_count if hasattr(table, 'get_sensor_count') else table.get_actuator_count
            return count_method()
        except Exception as e:
            print(f"Erro ao processar índice zero: {e}")
            return None
        
    def handle_dual_indices(self, structure, object_id, index1, index2, table):
        """
        Lida com solicitações com dois índices diferentes de zero
        
        Args:
            structure (int): Estrutura (2 para sensores, 3 para atuadores)
            object_id (int): ID do objeto a ser consultado
            index1 (int): Primeiro índice
            index2 (int): Segundo índice
            table (SensorsTable ou ActuatorsTable): Tabela a ser consultada
        
        Returns:
            list: Valores das instâncias no intervalo especificado
        """
        try:
            # Verifica se a tabela tem o método de obtenção de valor específico
            get_method = table.get_sensor_value if hasattr(table, 'get_sensor_value') else table.get_actuator_value
            
            # Valida intervalo de índices
            if index1 > index2:
                raise ValueError("Primeiro índice deve ser menor ou igual ao segundo")
            
            # Coleta valores para o intervalo de instâncias
            values = [get_method(i, object_id) for i in range(index1, index2 + 1)]
            return values
        except Exception as e:
            print(f"Erro ao processar dois índices: {e}")
            return None

class NotificationManager:
    """Gerencia o envio de notificações do agente"""
    def __init__(self, device, sensors, actuators, notification_rate=5):
        """
        Inicializa o gerenciador de notificações
        
        Args:
            device (DeviceGroup): Objeto representando o dispositivo
            sensors (SensorsTable): Tabela de sensores
            actuators (ActuatorsTable): Tabela de atuadores
            notification_rate (float, opcional): Taxa de notificações em segundos
        """
        self.device = device
        self.sensors = sensors
        self.actuators = actuators
        self.last_notification_time = 0
        self.notification_rate = notification_rate
        self.sent_message_ids = set()

    def should_send_notification(self):
        """
        Verifica se é hora de enviar uma notificação
        
        Returns:
            bool: True se deve enviar notificação, False caso contrário
        """
        current_time = time.time()
        return current_time - self.last_notification_time >= self.notification_rate

    def prepare_notification(self):
        """
        Prepara dados para notificação
        
        Returns:
            dict: Dicionário com IIDs e valores para notificação
        """
        return {
            'iids': ["2.3.1", "2.3.2", "1.9", "1.7"],
            'values': [
                f"{self.sensors.get_sensor_value(1, 3)}", 
                f"{self.sensors.get_sensor_value(2, 3)}", 
                f"{self.device.operational_status}", 
                self.device.get_uptime()
            ]
        }

    def update_notification_time(self):
        """
        Atualiza o timestamp da última notificação
        """
        self.last_notification_time = time.time()

    def check_duplicate_message(self, message_id):
        """
        Verifica se uma mensagem já foi enviada
        
        Args:
            message_id (str): Identificador da mensagem
        
        Returns:
            bool: True se for uma mensagem duplicada, False caso contrário
        """
        if message_id in self.sent_message_ids:
            return True
        
        # Mantém apenas os 1000 últimos message_ids
        if len(self.sent_message_ids) > 1000:
            self.sent_message_ids.pop()
        
        self.sent_message_ids.add(message_id)
        return False
    
class LSNMPvSMessage:
    """Implementação do protocolo L-SNMPvS"""
    TAG = "kdk847ufh84jg87g"
    
    @staticmethod
    def create_message(msg_type, iid_list=None, value_list=None, error_list=None):
        """Cria uma mensagem L-SNMPvS com validação rigorosa"""
        try:
            # Validações básicas
            if msg_type not in ['G', 'S', 'N', 'R']:
                raise ValueError(f"Tipo de mensagem inválido: {msg_type}")
                
            iid_list = iid_list or []
            value_list = value_list or []
            error_list = error_list or [ErrorCodes.NO_ERROR]
            
            # Gera timestamp apropriado
            if msg_type in ['G', 'S']: 
                now = datetime.now()
                timestamp = LSNMPvSTypes.encode_timestamp_full(
                    now.day, now.month, now.year,
                    now.hour, now.minute, now.second,
                    now.microsecond//1000
                )
            else:  
                uptime = time.time()
                days = int(uptime // 86400)
                hours = int((uptime % 86400) // 3600)
                mins = int((uptime % 3600) // 60)
                secs = int(uptime % 60)
                ms = int((uptime * 1000) % 1000)
                timestamp = LSNMPvSTypes.encode_timestamp_uptime(
                    days, hours, mins, secs, ms
                )
            
            # Gera identificador único
            msg_id = ''.join(random.choices("abcdefghijklmnopqrstuvwxyz1234567890", k=16))
            message_id = LSNMPvSTypes.encode_string(msg_id)
            
            # Codifica listas conforme especificação
            if iid_list:
                iid_list_str = LSNMPvSTypes.encode_string(','.join(str(iid) for iid in iid_list))
            else:
                iid_list_str = LSNMPvSTypes.encode_string("0")
            
            if value_list:
                value_list_str = LSNMPvSTypes.encode_string(','.join(str(v) for v in value_list))
            else:
                value_list_str = LSNMPvSTypes.encode_string("0")
            
            if error_list:
                error_list_str = LSNMPvSTypes.encode_string(','.join(str(e) for e in error_list))
            else:
                error_list_str = LSNMPvSTypes.encode_integer("0")
            
            # Monta a mensagem
            message = "|".join([
                LSNMPvSMessage.TAG + "\0", 
                msg_type + "\0",  
                timestamp,
                message_id,
                iid_list_str,
                value_list_str,
                error_list_str
            ])
            
            return message
            
        except Exception as e:
            print(f"Erro ao criar mensagem: {e}")
            return None

    @staticmethod
    def parse_message(message):
        """Analisa uma mensagem L-SNMPvS com validação rigorosa"""
        try:
            # Divide a mensagem
            parts = message.split("|")
            if len(parts) < 7:
                return None, "1"  
                
            tag, msg_type, timestamp_str, message_id_str, iid_list_str, value_list_str, error_list_str = parts[:7]
            
            # Remove \0 da tag e tipo se presentes
            tag = tag.rstrip("\0")
            msg_type = msg_type.rstrip("\0")
            
            # Validações básicas
            if tag != LSNMPvSMessage.TAG:
                return None, "2" 
                
            if msg_type not in ['G', 'S', 'N', 'R']:
                return None, "3" 
            
            # Decodifica campos
            _, timestamp_data = LSNMPvSTypes.decode_value(timestamp_str)
            if not timestamp_data:
                return None, "1" 
            
            _, message_id = LSNMPvSTypes.decode_value(message_id_str)
            if not message_id:
                return None, "1" 
            
            # Decodifica listas
            _, iid_list = LSNMPvSTypes.decode_value(iid_list_str)
            iid_list = [] if iid_list == "0" else iid_list.split(',')
            
            _, value_list = LSNMPvSTypes.decode_value(value_list_str)
            value_list = [] if value_list == "0" else value_list.split(',')
            
            _, error_list = LSNMPvSTypes.decode_value(error_list_str)
            error_list = ["0"] if error_list == "0" else str(error_list).split(',')
            
            # Valida os IIDs
            for iid in iid_list:
                valid, msg = LSNMPvSValidator.validate_iid(iid)
                if not valid:
                    return None, "5"  
                    
            return {
                'type': msg_type,
                'timestamp': timestamp_data,
                'message_id': message_id,
                'iid_list': iid_list,
                'value_list': value_list,
                'error_list': error_list
            }, "0"  
            
        except Exception as e:
            print(f"Erro ao processar mensagem: {e}")
            return None, "1" 