import datetime
from cryptography.fernet import Fernet
import hmac
import hashlib
from base64 import b64encode, b64decode
import json
import time
import threading
import logging

MAX_MESSAGE_SIZE = 4096  
MAX_TIME_DIFF = 300     
KEY_ROTATION_INTERVAL = 24 * 60 * 60  

class SecurityConfig:
    """Gere a configuração de segurança do L-SNMPvS com rotação de chaves"""
    
    CONFIG_FILE = "lsnmpvs_security.json"
    
    def __init__(self, key_rotation_interval=KEY_ROTATION_INTERVAL):
        self.key_rotation_interval = key_rotation_interval
        self.last_rotation = time.time()
        self.current_key = self.load_or_create()
        self.previous_key = None  
        
        # Inicia thread de rotação
        self.rotation_thread = threading.Thread(target=self._rotation_loop, daemon=True)
        self.rotation_thread.start()
    
    @staticmethod
    def load_or_create():
        """Carrega ou cria nova configuração"""
        try:
            with open(SecurityConfig.CONFIG_FILE, 'r') as f:
                config = json.load(f)
                return b64decode(config['key'])
        except:
            # Gera nova chave
            key = Fernet.generate_key()
            SecurityConfig.save(key)
            return key
            
    @staticmethod
    def save(key):
        """Salva configuração"""
        config = {'key': b64encode(key).decode()}
        with open(SecurityConfig.CONFIG_FILE, 'w') as f:
            json.dump(config, f)
    
    def rotate_key(self):
        """Executa rotação de chave"""
        if time.time() - self.last_rotation >= self.key_rotation_interval:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print("Rotacionando chave de segurança...")
            self.previous_key = self.current_key
            self.current_key = Fernet.generate_key()
            self.save(self.current_key)
            self.last_rotation = time.time()
            print(f"[{timestamp}] SEGURANÇA: Rotação de chave concluída com sucesso")
            return True
        return False
    
    def _rotation_loop(self):
        """Loop contínuo de verificação para rotação"""
        while True:
            try:
                self.rotate_key()
                time.sleep(60)  
            except Exception as e:
                print(f"Erro na rotação de chave: {e}")

class LSNMPvSSecure:
    """Implementa segurança para o protocolo L-SNMPvS com validações melhoradas"""
    
    def __init__(self, key=None):
        # Carrega ou gera chave
        if isinstance(key, SecurityConfig):
            self.security_config = key
        else:
            self.security_config = SecurityConfig()
        self.fernet = Fernet(self.security_config.current_key)
        
    def validate_message(self, message):
        """Validação adicional de mensagens"""
        try:
            # Verifica tamanho máximo
            if len(message) > MAX_MESSAGE_SIZE:
                print("Mensagem excede tamanho máximo permitido")
                return False
            
            # Verifica formato básico da mensagem
            parts = message.split(b'|')
            if len(parts) != 2:  
                print("Formato de mensagem inválido")
                return False
            
            # Decodifica mensagem para validar timestamp
            decrypted = self.decrypt(parts[0])
            if not decrypted:
                print("Falha ao decriptar mensagem")
                return False
                
            return True
                
        except Exception as e:
            print(f"Erro na validação da mensagem: {e}")
            return False
    
    def encrypt(self, data):
        """Cifra os dados"""
        if isinstance(data, str):
            data = data.encode()
        return self.fernet.encrypt(data)
    
    def decrypt(self, encrypted_data):
        """Decifra os dados com suporte a chave anterior"""
        try:
            return self.fernet.decrypt(encrypted_data)
        except:
            # Tenta com a chave anterior, se disponível
            if hasattr(self.security_config, 'previous_key') and self.security_config.previous_key:
                try:
                    temp_fernet = Fernet(self.security_config.previous_key)
                    return temp_fernet.decrypt(encrypted_data)
                except:
                    return None
            return None
            
    def create_hmac(self, data):
        """Gera HMAC para autenticação"""
        if isinstance(data, str):
            data = data.encode()
        h = hmac.new(self.security_config.current_key, data, hashlib.sha256)
        return b64encode(h.digest())
        
    def verify_hmac(self, data, received_hmac):
        """Verifica HMAC com suporte a chave anterior"""
        calculated_hmac = self.create_hmac(data)
        if hmac.compare_digest(calculated_hmac, received_hmac):
            return True
            
        # Tenta com a chave anterior
        if hasattr(self.security_config, 'previous_key') and self.security_config.previous_key:
            h = hmac.new(self.security_config.previous_key, 
                        data.encode() if isinstance(data, str) else data, 
                        hashlib.sha256)
            old_hmac = b64encode(h.digest())
            return hmac.compare_digest(old_hmac, received_hmac)
            
        return False
        
    def secure_message(self, message):
        """Prepara mensagem para envio seguro com validação"""
        if not isinstance(message, (str, bytes)):
            print("Tipo de mensagem inválido")
            return b'ERROR' 
            
        try:
            encrypted = self.encrypt(message)
            mac = self.create_hmac(message)
            secured = b'|'.join([encrypted, mac])
            
        
            return secured
                
        except Exception as e:
            print(f"Erro ao securizar mensagem: {e}")
            return b'ERROR'  
        
    def unsecure_message(self, secure_message):
        """Processa mensagem segura recebida com validação"""
        try:
            # Validação básica do formato da mensagem
            parts = secure_message.split(b'|')
            if len(parts) != 2:
                print("Formato de mensagem inválido")
                return None
                
            encrypted, mac = parts
            decrypted = self.decrypt(encrypted)
            
            if decrypted and self.verify_hmac(decrypted, mac):
                return decrypted
            else:
                print("Falha na verificação de autenticidade")
                return None
                
        except Exception as e:
            print(f"Erro ao processar mensagem segura: {e}")
            return None