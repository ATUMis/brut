#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# wifi_security_audit.py - Система аудита безопасности Wi-Fi для образовательных целей

import os
import sys
import time
import json
import socket
import struct
import subprocess
import threading
import hashlib
import itertools
from datetime import datetime
from collections import defaultdict, deque
from typing import Dict, List, Tuple, Optional, Set
import logging
import re
import csv

# Проверка прав администратора
if os.geteuid() != 0:
    print("[!] Требуются права администратора (sudo)")
    print("[!] Запустите: sudo python3 wifi_security_audit.py")
    sys.exit(1)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('wifi_audit.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class WiFiInterfaceManager:
    """Управление беспроводными интерфейсами"""
    
    def __init__(self):
        self.interface = None
        self.monitor_interface = None
        self.available_interfaces = []
        self.scan_results = []
        
    def get_wireless_interfaces(self) -> List[str]:
        """Получение списка беспроводных интерфейсов"""
        interfaces = []
        
        try:
            # Чтение сетевых интерфейсов
            with open('/proc/net/wireless', 'r') as f:
                content = f.read()
                
            # Поиск беспроводных интерфейсов
            result = subprocess.run(['iwconfig'], 
                                  capture_output=True, 
                                  text=True, 
                                  timeout=5)
            
            for line in result.stdout.split('\n'):
                if 'IEEE 802.11' in line:
                    iface = line.split()[0]
                    interfaces.append(iface)
            
            self.available_interfaces = interfaces
            return interfaces
            
        except Exception as e:
            logger.error(f"Ошибка получения интерфейсов: {e}")
            return []
    
    def set_interface(self, interface: str) -> bool:
        """Установка интерфейса для использования"""
        if interface in self.available_interfaces:
            self.interface = interface
            logger.info(f"Выбран интерфейс: {interface}")
            return True
        return False
    
    def enable_monitor_mode(self, interface: str = None) -> Optional[str]:
        """Включение режима мониторинга"""
        if not interface:
            interface = self.interface
        
        try:
            # Останавливаем интерфейс
            subprocess.run(['ip', 'link', 'set', interface, 'down'], 
                         check=True, 
                         timeout=10)
            
            # Включаем режим мониторинга
            subprocess.run(['iwconfig', interface, 'mode', 'monitor'], 
                         check=True, 
                         timeout=10)
            
            # Запускаем интерфейс
            subprocess.run(['ip', 'link', 'set', interface, 'up'], 
                         check=True, 
                         timeout=10)
            
            # Проверяем режим
            result = subprocess.run(['iwconfig', interface], 
                                  capture_output=True, 
                                  text=True, 
                                  timeout=5)
            
            if 'Mode:Monitor' in result.stdout:
                self.monitor_interface = interface
                logger.info(f"Режим мониторинга включен на {interface}")
                return interface
            
        except subprocess.CalledProcessError as e:
            logger.error(f"Ошибка включения режима мониторинга: {e}")
        
        return None
    
    def disable_monitor_mode(self) -> bool:
        """Выключение режима мониторинга"""
        if not self.monitor_interface:
            return False
        
        try:
            # Возвращаем управляемый режим
            subprocess.run(['ip', 'link', 'set', self.monitor_interface, 'down'], 
                         check=True, 
                         timeout=10)
            
            subprocess.run(['iwconfig', self.monitor_interface, 'mode', 'managed'], 
                         check=True, 
                         timeout=10)
            
            subprocess.run(['ip', 'link', 'set', self.monitor_interface, 'up'], 
                         check=True, 
                         timeout=10)
            
            logger.info(f"Режим мониторинга выключен на {self.monitor_interface}")
            self.monitor_interface = None
            return True
            
        except subprocess.CalledProcessError as e:
            logger.error(f"Ошибка выключения режима мониторинга: {e}")
            return False
    
    def scan_networks(self, duration: int = 10) -> List[Dict]:
        """Сканирование Wi-Fi сетей"""
        if not self.monitor_interface:
            logger.error("Требуется режим мониторинга")
            return []
        
        networks = []
        
        try:
            # Используем airodump-ng для сканирования
            scan_cmd = [
                'airodump-ng',
                self.monitor_interface,
                '--write', '/tmp/wifi_scan',
                '--output-format', 'csv',
                '--write-interval', '1'
            ]
            
            # Запускаем сканирование
            scan_process = subprocess.Popen(
                scan_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            
            # Ждем указанное время
            time.sleep(duration)
            
            # Останавливаем сканирование
            scan_process.terminate()
            scan_process.wait(timeout=5)
            
            # Читаем результаты из CSV
            csv_file = '/tmp/wifi_scan-01.csv'
            if os.path.exists(csv_file):
                networks = self._parse_airodump_csv(csv_file)
                # Удаляем временный файл
                os.remove(csv_file)
            
            self.scan_results = networks
            return networks
            
        except Exception as e:
            logger.error(f"Ошибка сканирования сетей: {e}")
            return []
    
    def _parse_airodump_csv(self, csv_file: str) -> List[Dict]:
        """Парсинг CSV файла airodump-ng"""
        networks = []
        
        try:
            with open(csv_file, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            
            # Находим начало секции с сетями
            start_index = 0
            for i, line in enumerate(lines):
                if line.startswith('BSSID, First time seen,'):
                    start_index = i + 1
                    break
            
            # Парсим сети
            for line in lines[start_index:]:
                if line.strip() == '':
                    break
                
                parts = line.split(',')
                if len(parts) >= 14:
                    network = {
                        'bssid': parts[0].strip(),
                        'first_seen': parts[1].strip(),
                        'last_seen': parts[2].strip(),
                        'channel': parts[3].strip(),
                        'speed': parts[4].strip(),
                        'privacy': parts[5].strip(),
                        'cipher': parts[6].strip(),
                        'authentication': parts[7].strip(),
                        'power': parts[8].strip(),
                        'beacons': parts[9].strip(),
                        'iv': parts[10].strip(),
                        'lan_ip': parts[11].strip(),
                        'id_length': parts[12].strip(),
                        'essid': parts[13].strip().strip('"'),
                        'key': parts[14].strip() if len(parts) > 14 else ''
                    }
                    
                    # Фильтруем скрытые сети
                    if network['essid']:
                        networks.append(network)
            
        except Exception as e:
            logger.error(f"Ошибка парсинга CSV: {e}")
        
        return networks

class SecurityAnalyzer:
    """Анализатор безопасности Wi-Fi сетей"""
    
    def __init__(self):
        self.vulnerabilities_db = self._load_vulnerabilities_db()
        self.common_weaknesses = self._load_common_weaknesses()
    
    def _load_vulnerabilities_db(self) -> Dict:
        """Загрузка базы данных уязвимостей"""
        return {
            'WEP': {
                'severity': 'CRITICAL',
                'description': 'Устаревший протокол шифрования, легко взламывается',
                'cve_list': ['CVE-2003-0143', 'CVE-2004-0220'],
                'recommendation': 'Перейти на WPA2 или WPA3'
            },
            'WPA': {
                'severity': 'HIGH',
                'description': 'Уязвим к атакам методом перебора при слабых паролях',
                'cve_list': ['CVE-2008-0163'],
                'recommendation': 'Использовать WPA2 с AES-CCMP'
            },
            'WPA2': {
                'severity': 'MEDIUM',
                'description': 'Уязвим к атаке KRACK (Key Reinstallation Attacks)',
                'cve_list': ['CVE-2017-13077', 'CVE-2017-13078'],
                'recommendation': 'Обновить прошивку роутера и использовать WPA3'
            },
            'WPA2-Personal': {
                'severity': 'MEDIUM',
                'description': 'Уязвим к офлайн-перебору при использовании слабых паролей',
                'cve_list': [],
                'recommendation': 'Использовать сложные пароли длиной не менее 12 символов'
            },
            'WPA3': {
                'severity': 'LOW',
                'description': 'Современный протокол, но могут быть реализационные уязвимости',
                'cve_list': ['CVE-2019-9494', 'CVE-2019-9495'],
                'recommendation': 'Обновлять прошивку регулярно'
            },
            'OPEN': {
                'severity': 'CRITICAL',
                'description': 'Сеть без шифрования, весь трафик открыт',
                'cve_list': [],
                'recommendation': 'Включить шифрование WPA2/WPA3'
            }
        }
    
    def _load_common_weaknesses(self) -> Dict:
        """Загрузка типовых слабостей"""
        return {
            'weak_passwords': [
                'password', '12345678', 'admin', 'qwerty',
                'letmein', 'welcome', 'monkey', '1234567890',
                'password123', '123456789', '1234567'
            ],
            'default_ssids': [
                'TP-LINK', 'Linksys', 'NETGEAR', 'D-Link',
                'ASUS', 'Tenda', 'Huawei', 'Xiaomi',
                'default', 'wireless', 'home'
            ],
            'weak_encryption': ['WEP', 'TKIP', 'OPEN'],
            'vulnerable_settings': [
                'WPS enabled', 'UPnP enabled',
                'Remote management', 'Default credentials'
            ]
        }
    
    def analyze_network(self, network: Dict) -> Dict:
        """Анализ безопасности одной сети"""
        analysis = {
            'bssid': network.get('bssid', ''),
            'essid': network.get('essid', ''),
            'security_score': 100,  # Начинаем с максимального балла
            'vulnerabilities': [],
            'recommendations': [],
            'threat_level': 'LOW'
        }
        
        # Проверка типа шифрования
        privacy = network.get('privacy', '').upper()
        cipher = network.get('cipher', '').upper()
        auth = network.get('authentication', '').upper()
        
        # Анализ протокола безопасности
        if 'WEP' in privacy:
            analysis['vulnerabilities'].append(self.vulnerabilities_db['WEP'])
            analysis['security_score'] -= 40
        elif 'WPA' in privacy and 'WPA2' not in privacy:
            analysis['vulnerabilities'].append(self.vulnerabilities_db['WPA'])
            analysis['security_score'] -= 20
        elif 'WPA2' in privacy:
            if 'PSK' in auth or 'PERSONAL' in auth:
                analysis['vulnerabilities'].append(self.vulnerabilities_db['WPA2-Personal'])
                analysis['security_score'] -= 15
            else:
                analysis['vulnerabilities'].append(self.vulnerabilities_db['WPA2'])
                analysis['security_score'] -= 10
        elif 'WPA3' in privacy:
            analysis['vulnerabilities'].append(self.vulnerabilities_db['WPA3'])
            analysis['security_score'] -= 5
        elif privacy == 'OPN':
            analysis['vulnerabilities'].append(self.vulnerabilities_db['OPEN'])
            analysis['security_score'] -= 50
        
        # Проверка на слабый шифр
        if 'TKIP' in cipher:
            analysis['vulnerabilities'].append({
                'severity': 'HIGH',
                'description': 'Используется устаревший шифр TKIP',
                'recommendation': 'Перейти на AES-CCMP'
            })
            analysis['security_score'] -= 15
        
        # Проверка SSID на стандартные значения
        essid = network.get('essid', '').upper()
        for default_ssid in self.common_weaknesses['default_ssids']:
            if default_ssid.upper() in essid:
                analysis['vulnerabilities'].append({
                    'severity': 'MEDIUM',
                    'description': f'Используется стандартный SSID: {network["essid"]}',
                    'recommendation': 'Изменить SSID на уникальное значение'
                })
                analysis['security_score'] -= 10
                break
        
        # Определение уровня угрозы
        if analysis['security_score'] <= 30:
            analysis['threat_level'] = 'CRITICAL'
        elif analysis['security_score'] <= 50:
            analysis['threat_level'] = 'HIGH'
        elif analysis['security_score'] <= 70:
            analysis['threat_level'] = 'MEDIUM'
        else:
            analysis['threat_level'] = 'LOW'
        
        # Генерация рекомендаций
        analysis['recommendations'] = self._generate_recommendations(analysis['vulnerabilities'])
        
        return analysis
    
    def _generate_recommendations(self, vulnerabilities: List[Dict]) -> List[str]:
        """Генерация рекомендаций по безопасности"""
        recommendations = []
        seen_recs = set()
        
        for vuln in vulnerabilities:
            rec = vuln.get('recommendation', '')
            if rec and rec not in seen_recs:
                recommendations.append(rec)
                seen_recs.add(rec)
        
        # Базовые рекомендации
        base_recommendations = [
            'Использовать пароли длиной не менее 12 символов',
            'Отключить WPS (Wi-Fi Protected Setup)',
            'Регулярно обновлять прошивку роутера',
            'Использовать сетевую сегментацию для гостевого доступа',
            'Включить фильтрацию по MAC-адресам для критичных устройств'
        ]
        
        for rec in base_recommendations:
            if rec not in seen_recs:
                recommendations.append(rec)
        
        return recommendations

class PasswordStrengthTester:
    """Тестер сложности паролей (образовательный)"""
    
    def __init__(self):
        self.common_passwords = self._load_common_passwords()
        self.patterns = [
            r'^\d+$',  # Только цифры
            r'^[a-zA-Z]+$',  # Только буквы
            r'^[a-z]+$',  # Только строчные буквы
            r'^[A-Z]+$',  # Только заглавные буквы
            r'^(.)\1+$',  # Один повторяющийся символ
        ]
    
    def _load_common_passwords(self) -> Set[str]:
        """Загрузка списка распространенных паролей"""
        common = {
            '12345678', 'password', '123456789', '1234567',
            'qwerty', 'abc123', 'monkey', '1234567890',
            'dragon', '11111111', 'baseball', 'iloveyou',
            'trustno1', '123456', 'sunshine', 'master',
            'welcome', 'shadow', 'ashley', 'football',
            'jesus', 'michael', 'ninja', 'mustang',
            'password1', '123456789', 'admin', 'qwerty123'
        }
        return common
    
    def test_password_strength(self, password: str) -> Dict:
        """Тестирование сложности пароля"""
        score = 0
        feedback = []
        
        # Длина пароля
        length = len(password)
        if length >= 12:
            score += 30
            feedback.append('✅ Длина пароля отличная (12+ символов)')
        elif length >= 8:
            score += 15
            feedback.append('⚠️ Длина пароля приемлемая (8+ символов)')
        else:
            feedback.append('❌ Пароль слишком короткий (< 8 символов)')
        
        # Разнообразие символов
        has_lower = any(c.islower() for c in password)
        has_upper = any(c.isupper() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(not c.isalnum() for c in password)
        
        char_types = sum([has_lower, has_upper, has_digit, has_special])
        
        if char_types == 4:
            score += 30
            feedback.append('✅ Используются все типы символов')
        elif char_types == 3:
            score += 20
            feedback.append('⚠️ Используются 3 типа символов')
        elif char_types == 2:
            score += 10
            feedback.append('⚠️ Используются только 2 типа символов')
        else:
            feedback.append('❌ Используется только 1 тип символов')
        
        # Проверка на шаблоны
        for pattern in self.patterns:
            if re.match(pattern, password):
                score -= 20
                feedback.append('❌ Пароль соответствует простому шаблону')
                break
        
        # Проверка на распространенные пароли
        if password.lower() in self.common_passwords:
            score = 0
            feedback.append('❌ Пароль находится в списке распространенных')
        
        # Энтропия
        entropy = self._calculate_entropy(password)
        if entropy > 3.5:
            score += 20
            feedback.append(f'✅ Высокая энтропия: {entropy:.2f} бит/символ')
        elif entropy > 2.5:
            score += 10
            feedback.append(f'⚠️ Средняя энтропия: {entropy:.2f} бит/символ')
        else:
            feedback.append(f'❌ Низкая энтропия: {entropy:.2f} бит/символ')
        
        # Определение уровня
        if score >= 70:
            strength = 'ОТЛИЧНО'
        elif score >= 50:
            strength = 'ХОРОШО'
        elif score >= 30:
            strength = 'СЛАБО'
        else:
            strength = 'ОЧЕНЬ СЛАБО'
        
        return {
            'score': score,
            'strength': strength,
            'feedback': feedback,
            'length': length,
            'entropy': entropy,
            'has_lower': has_lower,
            'has_upper': has_upper,
            'has_digit': has_digit,
            'has_special': has_special
        }
    
    def _calculate_entropy(self, password: str) -> float:
        """Вычисление энтропии пароля"""
        if not password:
            return 0.0
        
        # Определяем алфавит
        alphabet_size = 0
        if any(c.islower() for c in password):
            alphabet_size += 26
        if any(c.isupper() for c in password):
            alphabet_size += 26
        if any(c.isdigit() for c in password):
            alphabet_size += 10
        if any(not c.isalnum() for c in password):
            alphabet_size += 32  # Специальные символы
        
        # Вычисляем энтропию на символ
        import math
        if alphabet_size > 0:
            return math.log2(alphabet_size)
        return 0.0
    
    def generate_strong_password(self, length: int = 12) -> str:
        """Генерация сильного пароля (образовательная)"""
        import random
        import string
        
        characters = string.ascii_letters + string.digits + "!@#$%^&*"
        
        # Гарантируем наличие разных типов символов
        password = [
            random.choice(string.ascii_lowercase),
            random.choice(string.ascii_uppercase),
            random.choice(string.digits),
            random.choice("!@#$%^&*")
        ]
        
        # Добавляем случайные символы
        password += [random.choice(characters) for _ in range(length - 4)]
        
        # Перемешиваем
        random.shuffle(password)
        
        return ''.join(password)

class EducationalPasswordAudit:
    """Образовательный аудит паролей (без реального взлома)"""
    
    def __init__(self):
        self.wordlists = {
            'common': self._load_wordlist('common'),
            'russian': self._load_wordlist('russian'),
            'custom': set()
        }
    
    def _load_wordlist(self, name: str) -> Set[str]:
        """Загрузка словаря"""
        wordlists = {
            'common': {
                'password', '123456', 'qwerty', 'admin', 'welcome',
                'monkey', 'dragon', 'baseball', 'football', 'master',
                'hello', 'secret', 'letmein', 'superman', 'iloveyou'
            },
            'russian': {
                'пароль', 'привет', 'россия', 'москва', 'казань',
                'любовь', 'семья', 'работа', 'деньги', 'квартира',
                'автомобиль', 'компьютер', 'интернет', 'телефон'
            }
        }
        return wordlists.get(name, set())
    
    def add_custom_wordlist(self, filepath: str):
        """Добавление пользовательского словаря"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    word = line.strip()
                    if word:
                        self.wordlists['custom'].add(word)
        except Exception as e:
            logger.error(f"Ошибка загрузки словаря: {e}")
    
    def simulate_brute_force_attack(self, target_password: str, 
                                   max_attempts: int = 10000) -> Dict:
        """
        СИМУЛЯЦИЯ атаки методом перебора (образовательная)
        Не подключается к реальной сети!
        """
        logger.warning("ЗАПУЩЕНА СИМУЛЯЦИЯ АТАКИ НА СОБСТВЕННЫЙ ПАРОЛЬ")
        logger.warning("Эта функция НЕ подключается к реальным сетям!")
        
        results = {
            'target_password': target_password,
            'attempts_made': 0,
            'time_elapsed': 0,
            'found': False,
            'techniques_used': [],
            'vulnerabilities_found': []
        }
        
        start_time = time.time()
        
        # Техника 1: Проверка распространенных паролей
        for wordlist_name, wordlist in self.wordlists.items():
            if wordlist:
                for attempt, password in enumerate(wordlist):
                    results['attempts_made'] += 1
                    
                    if password == target_password:
                        results['found'] = True
                        results['techniques_used'].append(f'Словарь: {wordlist_name}')
                        results['vulnerabilities_found'].append(
                            f'Пароль найден в словаре {wordlist_name}'
                        )
                        break
                    
                    if results['attempts_made'] >= max_attempts:
                        break
            
            if results['found'] or results['attempts_made'] >= max_attempts:
                break
        
        # Техника 2: Простые вариации (если не нашли)
        if not results['found'] and results['attempts_made'] < max_attempts:
            variations = self._generate_variations(target_password)
            for variation in variations:
                results['attempts_made'] += 1
                
                if variation == target_password:
                    results['found'] = True
                    results['techniques_used'].append('Простые вариации')
                    break
                
                if results['attempts_made'] >= max_attempts:
                    break
        
        results['time_elapsed'] = time.time() - start_time
        
        # Анализ результатов
        if results['found']:
            logger.critical(f"ПАРОЛЬ УЯЗВИМ! Найден за {results['attempts_made']} попыток")
        else:
            logger.info(f"Пароль не найден за {results['attempts_made']} попыток")
        
        return results
    
    def _generate_variations(self, base_word: str) -> List[str]:
        """Генерация простых вариаций слова"""
        variations = []
        
        # Добавление цифр
        for i in range(100):
            variations.append(f"{base_word}{i}")
            variations.append(f"{i}{base_word}")
        
        # Простые замены
        replacements = {
            'a': '@', 'i': '1', 'e': '3',
            'o': '0', 's': '$', 't': '7'
        }
        
        for old, new in replacements.items():
            if old in base_word.lower():
                variations.append(base_word.lower().replace(old, new))
                variations.append(base_word.lower().replace(old, new).capitalize())
        
        return variations
    
    def estimate_cracking_time(self, password: str, 
                             hashing_speed: int = 100000) -> Dict:
        """Оценка времени взлома пароля (теоретическая)"""
        # Оценка сложности пароля
        tester = PasswordStrengthTester()
        strength = tester.test_password_strength(password)
        
        # Определяем размер алфавита
        alphabet_size = 0
        if strength['has_lower']:
            alphabet_size += 26
        if strength['has_upper']:
            alphabet_size += 26
        if strength['has_digit']:
            alphabet_size += 10
        if strength['has_special']:
            alphabet_size += 32
        
        # Общее количество возможных комбинаций
        total_combinations = alphabet_size ** strength['length']
        
        # Оценка времени при разных скоростях атаки
        times = {
            '1000_hash_per_sec': total_combinations / 1000,
            '10000_hash_per_sec': total_combinations / 10000,
            '100000_hash_per_sec': total_combinations / 100000,
            '1000000_hash_per_sec': total_combinations / 1000000,
            '1000000000_hash_per_sec': total_combinations / 1000000000,  # GPU кластер
        }
        
        # Преобразуем в читаемый формат
        readable_times = {}
        for speed, seconds in times.items():
            if seconds < 1:
                readable_times[speed] = "Меньше секунды"
            elif seconds < 60:
                readable_times[speed] = f"{seconds:.1f} секунд"
            elif seconds < 3600:
                readable_times[speed] = f"{seconds/60:.1f} минут"
            elif seconds < 86400:
                readable_times[speed] = f"{seconds/3600:.1f} часов"
            elif seconds < 31536000:
                readable_times[speed] = f"{seconds/86400:.1f} дней"
            else:
                readable_times[speed] = f"{seconds/31536000:.1f} лет"
        
        return {
            'password_length': strength['length'],
            'alphabet_size': alphabet_size,
            'total_combinations': total_combinations,
            'estimated_times': readable_times,
            'strength_rating': strength['strength']
        }

class WiFiSecurityReportGenerator:
    """Генератор отчетов по безопасности Wi-Fi"""
    
    def __init__(self, output_dir: str = './wifi_security_reports'):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
    
    def generate_network_report(self, network: Dict, analysis: Dict) -> str:
        """Генерация отчета по одной сети"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"network_report_{network['essid']}_{timestamp}.txt"
        filepath = os.path.join(self.output_dir, filename)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write("=" * 80 + "\n")
            f.write("ОТЧЕТ ПО БЕЗОПАСНОСТИ WI-FI СЕТИ\n")
            f.write("=" * 80 + "\n\n")
            
            f.write("ОСНОВНАЯ ИНФОРМАЦИЯ:\n")
            f.write(f"  SSID: {network.get('essid', 'Н/Д')}\n")
            f.write(f"  BSSID: {network.get('bssid', 'Н/Д')}\n")
            f.write(f"  Канал: {network.get('channel', 'Н/Д')}\n")
            f.write(f"  Шифрование: {network.get('privacy', 'Н/Д')}\n")
            f.write(f"  Аутентификация: {network.get('authentication', 'Н/Д')}\n")
            f.write(f"  Мощность сигнала: {network.get('power', 'Н/Д')} dB\n\n")
            
            f.write("АНАЛИЗ БЕЗОПАСНОСТИ:\n")
            f.write(f"  Оценка безопасности: {analysis['security_score']}/100\n")
            f.write(f"  Уровень угрозы: {analysis['threat_level']}\n\n")
            
            if analysis['vulnerabilities']:
                f.write("ОБНАРУЖЕННЫЕ УЯЗВИМОСТИ:\n")
                for i, vuln in enumerate(analysis['vulnerabilities'], 1):
                    f.write(f"  {i}. [{vuln['severity']}] {vuln['description']}\n")
                f.write("\n")
            
            if analysis['recommendations']:
                f.write("РЕКОМЕНДАЦИИ ПО УСТРАНЕНИЮ:\n")
                for i, rec in enumerate(analysis['recommendations'], 1):
                    f.write(f"  {i}. {rec}\n")
            
            f.write("\n" + "=" * 80 + "\n")
            f.write(f"Отчет сгенерирован: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 80 + "\n")
        
        logger.info(f"Отчет сохранен: {filepath}")
        return filepath
    
    def generate_comprehensive_report(self, networks: List[Dict], 
                                    analyses: List[Dict]) -> str:
        """Генерация комплексного отчета"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"comprehensive_wifi_report_{timestamp}.html"
        filepath = os.path.join(self.output_dir, filename)
        
        # Группируем по уровню угроз
        threat_groups = defaultdict(list)
        for network, analysis in zip(networks, analyses):
            threat_groups[analysis['threat_level']].append((network, analysis))
        
        # Генерируем HTML отчет
        html_content = self._generate_html_report(threat_groups)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        # Также сохраняем в JSON для дальнейшего анализа
        json_file = filepath.replace('.html', '.json')
        report_data = {
            'generated_at': datetime.now().isoformat(),
            'total_networks': len(networks),
            'networks': [],
            'statistics': {
                'critical': len(threat_groups.get('CRITICAL', [])),
                'high': len(threat_groups.get('HIGH', [])),
                'medium': len(threat_groups.get('MEDIUM', [])),
                'low': len(threat_groups.get('LOW', []))
            }
        }
        
        for network, analysis in zip(networks, analyses):
            report_data['networks'].append({
                'network_info': network,
                'security_analysis': analysis
            })
        
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)
        
        logger.info(f"Комплексный отчет сохранен: {filepath}")
        logger.info(f"JSON данные: {json_file}")
        
        return filepath
    
    def _generate_html_report(self, threat_groups: Dict) -> str:
        """Генерация HTML отчета"""
        colors = {
            'CRITICAL': '#ff4444',
            'HIGH': '#ff8800',
            'MEDIUM': '#ffbb33',
            'LOW': '#00C851'
        }
        
        html = """<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Отчет по безопасности Wi-Fi сетей</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }
        .container { max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 10px; }
        .header { text-align: center; margin-bottom: 30px; }
        .threat-card { padding: 15px; margin: 10px 0; border-radius: 5px; }
        .network-item { background: #f8f9fa; padding: 10px; margin: 5px 0; border-left: 4px solid; }
        .vulnerability { color: #dc3545; margin: 5px 0; }
        .recommendation { color: #28a745; margin: 5px 0; }
        .stats { display: flex; justify-content: space-around; margin: 20px 0; }
        .stat-item { text-align: center; padding: 15px; border-radius: 5px; color: white; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background-color: #4CAF50; color: white; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>📡 Отчет аудита безопасности Wi-Fi сетей</h1>
            <p>Сгенерирован: """ + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + """</p>
        </div>
        
        <div class="stats">
"""
        
        # Статистика
        for threat_level, color in colors.items():
            count = len(threat_groups.get(threat_level, []))
            html += f"""
            <div class="stat-item" style="background: {color};">
                <h3>{threat_level}</h3>
                <h2>{count}</h2>
                <p>сетей</p>
            </div>
"""
        
        html += """
        </div>
"""
        
        # Детали по сетям
        for threat_level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            networks = threat_groups.get(threat_level, [])
            if networks:
                html += f"""
        <div class="threat-card" style="border: 2px solid {colors[threat_level]};">
            <h2 style="color: {colors[threat_level]};">Уровень угрозы: {threat_level}</h2>
"""
                
                for network, analysis in networks:
                    html += f"""
            <div class="network-item" style="border-color: {colors[threat_level]};">
                <h3>{network.get('essid', 'Скрытая сеть')}</h3>
                <p><strong>BSSID:</strong> {network.get('bssid', 'Н/Д')}</p>
                <p><strong>Шифрование:</strong> {network.get('privacy', 'Н/Д')}</p>
                <p><strong>Оценка безопасности:</strong> {analysis['security_score']}/100</p>
                
                <div class="vulnerabilities">
                    <h4>Уязвимости:</h4>
                    <ul>
"""
                    
                    for vuln in analysis.get('vulnerabilities', []):
                        html += f"""
                        <li class="vulnerability">[{vuln['severity']}] {vuln['description']}</li>
"""
                    
                    html += """
                    </ul>
                </div>
                
                <div class="recommendations">
                    <h4>Рекомендации:</h4>
                    <ul>
"""
                    
                    for rec in analysis.get('recommendations', []):
                        html += f"""
                        <li class="recommendation">{rec}</li>
"""
                    
                    html += """
                    </ul>
                </div>
            </div>
"""
                
                html += """
        </div>
"""
        
        # Заключение
        html += """
        <div style="margin-top: 30px; padding: 20px; background: #e3f2fd; border-radius: 5px;">
            <h2>Заключение и общие рекомендации</h2>
            <ol>
                <li>Всегда используйте WPA2/WPA3 с шифрованием AES</li>
                <li>Устанавливайте пароли длиной не менее 12 символов</li>
                <li>Регулярно обновляйте прошивку роутера</li>
                <li>Отключайте WPS и UPnP если они не нужны</li>
                <li>Используйте сетевую сегментацию для изоляции устройств</li>
                <li>Ведите журнал подключений к сети</li>
                <li>Рассмотрите использование RADIUS сервера для аутентификации</li>
            </ol>
        </div>
        
        <footer style="margin-top: 40px; text-align: center; color: #666;">
            <p>Этот отчет сгенерирован образовательным инструментом для тестирования безопасности Wi-Fi сетей.</p>
            <p>Используйте полученную информацию только для повышения безопасности собственных сетей.</p>
            <p>© Система аудита безопасности Wi-Fi, """ + str(datetime.now().year) + """</p>
        </footer>
    </div>
</body>
</html>"""
        
        return html

class WiFiDefenseTrainer:
    """Тренер по защите Wi-Fi сетей"""
    
    def __init__(self):
        self.scenarios = self._load_training_scenarios()
    
    def _load_training_scenarios(self) -> List[Dict]:
        """Загрузка тренировочных сценариев"""
        return [
            {
                'id': 'SCENARIO_001',
                'title': 'Обнаружение роутера с настройками по умолчанию',
                'description': 'Администратор забыл изменить пароль по умолчанию на роутере.',
                'tasks': [
                    'Найти документацию к роутеру',
                    'Попробовать стандартные учетные данные',
                    'Проверить доступ к веб-интерфейсу',
                    'Изменить пароль администратора'
                ],
                'solution': 'Всегда менять пароли по умолчанию при настройке нового оборудования.'
            },
            {
                'id': 'SCENARIO_002',
                'title': 'Слабое шифрование WEP',
                'description': 'В сети используется устаревший протокол шифрования WEP.',
                'tasks': [
                    'Проанализировать тип шифрования',
                    'Оценить время взлома WEP',
                    'Перевести сеть на WPA2/AES',
                    'Настроить сложный пароль'
                ],
                'solution': 'Немедленно перейти на WPA2 или WPA3 с шифрованием AES-CCMP.'
            },
            {
                'id': 'SCENARIO_003',
                'title': 'Уязвимость WPS',
                'description': 'Включена функция WPS, которая может быть взломана за несколько часов.',
                'tasks': [
                    'Проверить статус WPS',
                    'Отключить WPS в настройках',
                    'Проверить, что WPS действительно отключен',
                    'Вести журнал изменений'
                ],
                'solution': 'WPS должен быть отключен на всех рабочих сетях.'
            },
            {
                'id': 'SCENARIO_004',
                'title': 'Открытая гостевая сеть',
                'description': 'Гостевая сеть не имеет пароля и не изолирована от основной сети.',
                'tasks': [
                    'Настроить отдельную VLAN для гостей',
                    'Установить пароль на гостевую сеть',
                    'Настроить ограничение по времени',
                    'Вести журнал гостевых подключений'
                ],
                'solution': 'Гостевые сети должны быть изолированы и защищены.'
            }
        ]
    
    def run_training(self, scenario_id: str):
        """Запуск тренировочного сценария"""
        scenario = next((s for s in self.scenarios if s['id'] == scenario_id), None)
        
        if not scenario:
            logger.error(f"Сценарий {scenario_id} не найден")
            return
        
        print("\n" + "="*80)
        print(f"ТРЕНИРОВОЧНЫЙ СЦЕНАРИЙ: {scenario['title']}")
        print("="*80)
        print(f"\nОписание: {scenario['description']}")
        print(f"\nЗадачи:")
        
        for i, task in enumerate(scenario['tasks'], 1):
            print(f"  {i}. {task}")
        
        print("\nВведите решение для каждой задачи (или 'hint' для подсказки):")
        
        answers = []
        for i, task in enumerate(scenario['tasks']):
            print(f"\nЗадача {i+1}: {task}")
            answer = input("Ваше решение: ")
            
            if answer.lower() == 'hint':
                print(f"Подсказка: {scenario['solution'][:100]}...")
                answer = input("Теперь ваше решение: ")
            
            answers.append(answer)
        
        print(f"\nРешение сценария: {scenario['solution']}")
        
        # Оценка
        print("\nОценка ваших решений:")
        for i, (task, answer) in enumerate(zip(scenario['tasks'], answers), 1):
            if answer:
                print(f"  Задача {i}: ✓ Решение предоставлено")
            else:
                print(f"  Задача {i}: ✗ Решение отсутствует")
        
        print("\nРекомендуется изучить материалы по:")
        print("  - Безопасной настройке роутеров")
        print("  - Современным протоколам шифрования")
        print("  - Сетевой сегментации")
        print("  - Мониторингу сетевой активности")

def main():
    """Главная функция"""
    print("\n" + "="*80)
    print("СИСТЕМА АУДИТА БЕЗОПАСНОСТИ WI-FI СЕТЕЙ")
    print("="*80)
    print("ИСПОЛЬЗУЙТЕ ТОЛЬКО ДЛЯ ТЕСТИРОВАНИЯ СОБСТВЕННЫХ СЕТЕЙ С РАЗРЕШЕНИЯ!")
    print("="*80)
    
    # Инициализация компонентов
    interface_mgr = WiFiInterfaceManager()
    security_analyzer = SecurityAnalyzer()
    password_tester = PasswordStrengthTester()
    password_audit = EducationalPasswordAudit()
    report_gen = WiFiSecurityReportGenerator()
    defense_trainer = WiFiDefenseTrainer()
    
    try:
        # Получение интерфейсов
        print("\n[1] Поиск беспроводных интерфейсов...")
        interfaces = interface_mgr.get_wireless_interfaces()
        
        if not interfaces:
            print("❌ Беспроводные интерфейсы не найдены")
            return
        
        print(f"✅ Найдено интерфейсов: {', '.join(interfaces)}")
        
        # Выбор интерфейса
        if len(interfaces) == 1:
            interface = interfaces[0]
        else:
            print("\nВыберите интерфейс:")
            for i, iface in enumerate(interfaces, 1):
                print(f"  {i}. {iface}")
            
            choice = int(input("\nВаш выбор: ")) - 1
            interface = interfaces[choice]
        
        interface_mgr.set_interface(interface)
        
        # Включение режима мониторинга
        print(f"\n[2] Включение режима мониторинга на {interface}...")
        monitor_iface = interface_mgr.enable_monitor_mode()
        
        if not monitor_iface:
            print("❌ Не удалось включить режим мониторинга")
            return
        
        # Сканирование сетей
        print("\n[3] Сканирование Wi-Fi сетей...")
        print("    Это займет 10-15 секунд...")
        
        networks = interface_mgr.scan_networks(duration=15)
        
        if not networks:
            print("❌ Не найдено ни одной сети")
            interface_mgr.disable_monitor_mode()
            return
        
        print(f"✅ Найдено сетей: {len(networks)}")
        
        # Вывод списка сетей
        print("\n" + "="*80)
        print("ОБНАРУЖЕННЫЕ СЕТИ:")
        print("="*80)
        
        for i, network in enumerate(networks, 1):
            essid = network['essid'] if network['essid'] else 'Скрытая сеть'
            print(f"{i:2}. {essid:20} | {network['bssid']:17} | "
                  f"Канал: {network['channel']:>3} | "
                  f"Шифрование: {network['privacy']:10} | "
                  f"Сигнал: {network['power']}")
        
        # Анализ безопасности
        print("\n[4] Анализ безопасности сетей...")
        analyses = []
        
        for network in networks:
            analysis = security_analyzer.analyze_network(network)
            analyses.append(analysis)
            
            # Вывод краткой информации
            if analysis['threat_level'] in ['CRITICAL', 'HIGH']:
                print(f"⚠️  {network['essid']}: {analysis['threat_level']} - "
                      f"{analysis['security_score']}/100")
        
        # Генерация отчетов
        print("\n[5] Генерация отчетов...")
        for network, analysis in zip(networks, analyses):
            if analysis['threat_level'] in ['CRITICAL', 'HIGH']:
                report_gen.generate_network_report(network, analysis)
        
        # Комплексный отчет
        report_file = report_gen.generate_comprehensive_report(networks, analyses)
        
        # Тестирование паролей (образовательное)
        print("\n[6] Образовательный модуль тестирования паролей")
        print("    Проверка устойчивости паролей к перебору (симуляция)")
        
        test_password = input("\nВведите пароль для тестирования (или Enter для пропуска): ")
        
        if test_password:
            print("\nТестирование сложности пароля...")
            strength = password_tester.test_password_strength(test_password)
            
            print(f"\nРезультаты тестирования пароля:")
            print(f"  Длина: {strength['length']} символов")
            print(f"  Оценка: {strength['score']}/100")
            print(f"  Уровень: {strength['strength']}")
            print(f"  Энтропия: {strength['entropy']:.2f} бит/символ")
            
            print("\nРекомендации:")
            for feedback in strength['feedback']:
                print(f"  {feedback}")
            
            # Оценка времени взлома
            print("\nОценка времени взлома (теоретическая):")
            time_estimate = password_audit.estimate_cracking_time(test_password)
            
            for speed, time_str in time_estimate['estimated_times'].items():
                speed_name = speed.replace('_hash_per_sec', ' хешей/сек')
                print(f"  {speed_name}: {time_str}")
            
            # Генерация сильного пароля
            print("\nПример сильного пароля:")
            strong_pass = password_tester.generate_strong_password()
            print(f"  {strong_pass}")
        
        # Тренировка по защите
        print("\n[7] Тренировка по защите Wi-Fi сетей")
        run_training = input("Запустить тренировочные сценарии? (y/n): ")
        
        if run_training.lower() == 'y':
            print("\nДоступные сценарии:")
            for scenario in defense_trainer.scenarios:
                print(f"  {scenario['id']}: {scenario['title']}")
            
            scenario_id = input("\nВведите ID сценария (или Enter для пропуска): ")
            if scenario_id:
                defense_trainer.run_training(scenario_id)
        
        # Выключение режима мониторинга
        print("\n[8] Возврат интерфейса в нормальный режим...")
        interface_mgr.disable_monitor_mode()
        
        # Итоги
        print("\n" + "="*80)
        print("АУДИТ ЗАВЕРШЕН")
        print("="*80)
        
        # Статистика
        critical_count = sum(1 for a in analyses if a['threat_level'] == 'CRITICAL')
        high_count = sum(1 for a in analyses if a['threat_level'] == 'HIGH')
        
        print(f"Проанализировано сетей: {len(networks)}")
        print(f"Критически уязвимых: {critical_count}")
        print(f"Высокорисковых: {high_count}")
        print(f"\nОтчеты сохранены в директории: {report_gen.output_dir}")
        
        if critical_count > 0:
            print("\n⚠️  ВНИМАНИЕ: Обнаружены критические уязвимости!")
            print("   Рекомендуется немедленно усилить безопасность сетей.")
        
        print("\nРекомендуемые действия:")
        print("1. Обновить прошивки роутеров")
        print("2. Сменить пароли на сложные")
        print("3. Перейти на WPA2/WPA3 с AES шифрованием")
        print("4. Отключить WPS и ненужные сервисы")
        print("5. Включить фильтрацию по MAC-адресам")
        
    except KeyboardInterrupt:
        print("\n\nАудит прерван пользователем")
        interface_mgr.disable_monitor_mode()
    except Exception as e:
        print(f"\n❌ Ошибка: {e}")
        interface_mgr.disable_monitor_mode()
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()