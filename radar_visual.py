import pygame
import math
import serial
import sys
import time
import threading
import subprocess
import queue
import sqlite3
from datetime import datetime
from collections import deque

# ===== CONFIGURATION =====
PORT = "/dev/ttyUSB0"          # Change if needed (e.g., /dev/ttyACM0)
BAUD = 9600
MAX_DIST = 150                # Maximum range in cm (1.5 meters)
DANGER_DIST = 100              # Warning threshold in cm (1 meter)
CRITICAL_DIST = 50             # Critical threshold in cm (0.5 meters)
SAFE_DIST = 120                # Safe zone threshold
DB_NAME = "radar_detections.db"  # Database name
# =========================

class DatabaseManager:
    """Manage database operations for radar detections"""
    def __init__(self, db_name=DB_NAME):
        self.db_name = db_name
        self.conn = None
        self.cursor = None
        self.init_database()
    
    def init_database(self):
        """Initialize database and create tables"""
        try:
            self.conn = sqlite3.connect(self.db_name, check_same_thread=False)
            self.cursor = self.conn.cursor()
            
            # Create detections table
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS detections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    angle INTEGER,
                    distance INTEGER,
                    zone TEXT,
                    warning_type TEXT,
                    message TEXT,
                    date TEXT,
                    time TEXT
                )
            ''')
            
            # Create events table for important events
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT,
                    distance INTEGER,
                    severity TEXT,
                    description TEXT,
                    date TEXT,
                    time TEXT
                )
            ''')
            
            # Create statistics table
            self.cursor.execute('''
                CREATE TABLE IF NOT EXISTS statistics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    date TEXT UNIQUE,
                    total_detections INTEGER,
                    critical_count INTEGER,
                    danger_count INTEGER,
                    monitoring_count INTEGER,
                    max_distance INTEGER,
                    min_distance INTEGER,
                    avg_distance REAL
                )
            ''')
            
            self.conn.commit()
            print("✓ Database initialized successfully")
            
        except Exception as e:
            print(f"✗ Database error: {e}")
    
    def save_detection(self, angle, distance, zone, warning_type, message=""):
        """Save a detection to database"""
        try:
            now = datetime.now()
            timestamp = now.strftime("%Y-%m-%d %H:%M:%S")
            date = now.strftime("%Y-%m-%d")
            time_str = now.strftime("%H:%M:%S")
            
            self.cursor.execute('''
                INSERT INTO detections (timestamp, angle, distance, zone, warning_type, message, date, time)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (timestamp, angle, distance, zone, warning_type, message, date, time_str))
            
            self.conn.commit()
            return True
        except Exception as e:
            print(f"✗ Failed to save detection: {e}")
            return False
    
    def save_security_event(self, event_type, distance, severity, description):
        """Save security events (intrusions, warnings)"""
        try:
            now = datetime.now()
            timestamp = now.strftime("%Y-%m-%d %H:%M:%S")
            date = now.strftime("%Y-%m-%d")
            time_str = now.strftime("%H:%M:%S")
            
            self.cursor.execute('''
                INSERT INTO security_events (timestamp, event_type, distance, severity, description, date, time)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (timestamp, event_type, distance, severity, description, date, time_str))
            
            self.conn.commit()
            print(f"📝 Security event saved: {event_type} - {description}")
            return True
        except Exception as e:
            print(f"✗ Failed to save security event: {e}")
            return False
    
    def update_statistics(self, distance, zone):
        """Update daily statistics"""
        try:
            today = datetime.now().strftime("%Y-%m-%d")
            
            # Check if statistics for today exist
            self.cursor.execute('SELECT * FROM statistics WHERE date = ?', (today,))
            result = self.cursor.fetchone()
            
            if result:
                # Update existing
                total = result[2] + 1
                critical = result[3] + (1 if zone == "critical" else 0)
                danger = result[4] + (1 if zone == "danger" else 0)
                monitoring = result[5] + (1 if zone == "monitoring" else 0)
                max_dist = max(result[6], distance)
                min_dist = min(result[7], distance) if result[7] > 0 else distance
                avg_dist = (result[8] * result[2] + distance) / total
                
                self.cursor.execute('''
                    UPDATE statistics 
                    SET total_detections=?, critical_count=?, danger_count=?, monitoring_count=?,
                        max_distance=?, min_distance=?, avg_distance=?
                    WHERE date=?
                ''', (total, critical, danger, monitoring, max_dist, min_dist, avg_dist, today))
            else:
                # Insert new
                critical = 1 if zone == "critical" else 0
                danger = 1 if zone == "danger" else 0
                monitoring = 1 if zone == "monitoring" else 0
                
                self.cursor.execute('''
                    INSERT INTO statistics (date, total_detections, critical_count, danger_count, 
                                          monitoring_count, max_distance, min_distance, avg_distance)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (today, 1, critical, danger, monitoring, distance, distance, distance))
            
            self.conn.commit()
        except Exception as e:
            print(f"✗ Statistics update error: {e}")
    
    def get_recent_detections(self, limit=50):
        """Get recent detections from database"""
        try:
            self.cursor.execute('''
                SELECT timestamp, distance, zone, warning_type 
                FROM detections 
                ORDER BY id DESC 
                LIMIT ?
            ''', (limit,))
            return self.cursor.fetchall()
        except Exception as e:
            print(f"✗ Failed to get recent detections: {e}")
            return []
    
    def get_statistics(self):
        """Get today's statistics"""
        try:
            today = datetime.now().strftime("%Y-%m-%d")
            self.cursor.execute('SELECT * FROM statistics WHERE date = ?', (today,))
            return self.cursor.fetchone()
        except Exception as e:
            print(f"✗ Failed to get statistics: {e}")
            return None
    
    def export_to_csv(self):
        """Export detections to CSV file"""
        try:
            filename = f"radar_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            self.cursor.execute('''
                SELECT timestamp, angle, distance, zone, warning_type, message 
                FROM detections 
                ORDER BY id DESC
            ''')
            rows = self.cursor.fetchall()
            
            import csv
            with open(filename, 'w', newline='') as csvfile:
                writer = csv.writer(csvfile)
                writer.writerow(['Timestamp', 'Angle', 'Distance(cm)', 'Zone', 'Warning Type', 'Message'])
                writer.writerows(rows)
            
            print(f"✓ Data exported to {filename}")
            return filename
        except Exception as e:
            print(f"✗ Export failed: {e}")
            return None
    
    def close(self):
        """Close database connection"""
        if self.conn:
            self.conn.close()


class AsyncVoiceSystem:
    """Asynchronous voice system with natural female voice"""
    def __init__(self):
        self.voice_queue = queue.Queue()
        self.voice_thread = None
        self.running = False
        self.voice_enabled = True
        self.espeak_available = False
        self.last_spoken_message = ""
        self.last_spoken_time = 0
        self.message_cooldown = 4
        self.priority_messages = {}
        self.lock = threading.Lock()
        
        # Natural female voice settings
        self.female_voices = ['en-us+f2', 'en-us+f1', 'en-us', 'en-sc+f2', 'en-uk+f2']
        self.current_voice = self.female_voices[0]
        self.speech_rate = 135
        self.speech_pitch = 55
        self.speech_volume = 180
        self.word_gap = 8
        
        try:
            result = subprocess.run(['which', 'espeak'], 
                                  capture_output=True, 
                                  text=True)
            if result.returncode == 0:
                self.espeak_available = True
                print("✓ Voice system ready (eSpeak found)")
                self.test_female_voice()
                self.start_voice_thread()
            else:
                print("⚠ eSpeak not found. Install with: sudo apt install espeak")
        except Exception as e:
            print(f"⚠ Could not initialize voice system: {e}")
    
    def test_female_voice(self):
        for voice in self.female_voices:
            try:
                test_process = subprocess.Popen(['espeak', '-v', voice, '--version'],
                                               stdout=subprocess.DEVNULL,
                                               stderr=subprocess.DEVNULL)
                test_process.wait(timeout=1)
                self.current_voice = voice
                print(f"✓ Using natural female voice: {voice}")
                break
            except:
                continue
    
    def start_voice_thread(self):
        self.running = True
        self.voice_thread = threading.Thread(target=self._process_voice_queue, daemon=True)
        self.voice_thread.start()
    
    def _process_voice_queue(self):
        while self.running:
            try:
                message = self.voice_queue.get(timeout=0.5)
                
                if message and self.voice_enabled and self.espeak_available:
                    try:
                        subprocess.Popen([
                            'espeak', '-v', self.current_voice, '-s', str(self.speech_rate),
                            '-p', str(self.speech_pitch), '-a', str(self.speech_volume),
                            '-g', str(self.word_gap), '-k', '10', '-l', '5', message
                        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        print(f"🎤🗣️ {message}")
                    except Exception as e:
                        print(f"⚠ Voice error: {e}")
                
                self.voice_queue.task_done()
                time.sleep(0.5)
            except queue.Empty:
                continue
    
    def speak(self, message, priority="normal"):
        if not self.voice_enabled or not self.espeak_available:
            print(f"📢 {message}")
            return
        
        current_time = time.time()
        
        with self.lock:
            if message == self.last_spoken_message:
                if current_time - self.last_spoken_time < self.message_cooldown:
                    return
        
        cooldown = 3 if priority == "critical" else 4 if priority == "danger" else 6
        if message in self.priority_messages:
            if current_time - self.priority_messages[message] < cooldown:
                return
        
        with self.lock:
            self.last_spoken_message = message
            self.last_spoken_time = current_time
            self.priority_messages[message] = current_time
        
        # Clean old messages
        with self.lock:
            old_messages = [msg for msg, ts in self.priority_messages.items() 
                          if current_time - ts > 10]
            for msg in old_messages:
                del self.priority_messages[msg]
        
        try:
            self.voice_queue.put_nowait(message)
        except queue.Full:
            print("Voice queue full, skipping message")
    
    def toggle_voice(self):
        self.voice_enabled = not self.voice_enabled
        status = "enabled" if self.voice_enabled else "disabled"
        print(f"🎤 Voice {status}")
        if self.voice_enabled:
            self.speak(f"Voice warnings {status}", priority="normal")
        return self.voice_enabled
    
    def stop(self):
        self.running = False
        if self.voice_thread:
            self.voice_thread.join(timeout=1)


class RadarReader:
    def __init__(self, voice_system, db_manager):
        self.ser = None
        self.running = False
        self.detections = []
        self.latest_distance = 0
        self.voice_system = voice_system
        self.db_manager = db_manager
        self.distance_history = deque(maxlen=10)
        self.last_voice_check = 0
        self.last_db_save = 0
        self.warning_states = {
            'critical': False,
            'danger': False,
            'monitoring': False,
            'last_distance': 0,
            'last_warning_time': 0
        }

    def connect(self):
        try:
            self.ser = serial.Serial(PORT, BAUD, timeout=1)
            time.sleep(2)
            self.running = True
            print(f"✓ Connected to {PORT}")
            return True
        except Exception as e:
            print(f"✗ Failed to connect: {e}")
            return False

    def read_loop(self):
        while self.running:
            try:
                if self.ser.in_waiting:
                    line = self.ser.readline().decode().strip()
                    if ',' in line:
                        angle, dist = map(int, line.split(','))
                        self.latest_distance = dist
                        self.distance_history.append(dist)
                        
                        if 0 < dist <= MAX_DIST:
                            self.detections.append((angle, dist, time.time()))
                            if len(self.detections) > 300:
                                self.detections.pop(0)
                            
                            current_time = time.time()
                            
                            # Check voice warnings
                            if current_time - self.last_voice_check > 0.3:
                                self.check_and_warn(dist, angle)
                                self.last_voice_check = current_time
                            
                            # Save to database (every detection)
                            if current_time - self.last_db_save > 0.5:
                                self.save_to_database(angle, dist)
                                self.last_db_save = current_time
                                
            except Exception as e:
                pass
            time.sleep(0.01)
    
    def save_to_database(self, angle, distance):
        """Save detection to database with zone classification"""
        if distance <= CRITICAL_DIST:
            zone = "critical"
            warning_type = "critical"
            message = f"CRITICAL: Intruder at {distance}cm"
        elif distance <= DANGER_DIST:
            zone = "danger"
            warning_type = "danger"
            message = f"WARNING: Object at {distance}cm"
        elif distance <= MAX_DIST:
            zone = "monitoring"
            warning_type = "monitoring"
            message = f"Monitoring: Object at {distance}cm"
        else:
            return
        
        # Save to database
        self.db_manager.save_detection(angle, distance, zone, warning_type, message)
        self.db_manager.update_statistics(distance, zone)
        
        # Save security event for critical/danger
        if zone in ["critical", "danger"]:
            severity = "HIGH" if zone == "critical" else "MEDIUM"
            self.db_manager.save_security_event(
                event_type="INTRUSION_ALERT",
                distance=distance,
                severity=severity,
                description=message
            )
    
    def check_and_warn(self, distance, angle):
        """Check distance and warn with database logging"""
        current_time = time.time()
        
        if current_time - self.warning_states['last_warning_time'] < 2.0:
            return
        
        if distance <= CRITICAL_DIST:
            if not self.warning_states['critical']:
                message = "Critical danger. Someone is extremely close to the restricted area."
                self.voice_system.speak(message, priority="critical")
                self.db_manager.save_security_event(
                    event_type="CRITICAL_INTRUSION",
                    distance=distance,
                    severity="CRITICAL",
                    description=f"Critical intrusion at {distance}cm"
                )
                self.warning_states['critical'] = True
                self.warning_states['danger'] = False
                self.warning_states['monitoring'] = False
                self.warning_states['last_warning_time'] = current_time
                
        elif distance <= DANGER_DIST:
            if not self.warning_states['danger'] and not self.warning_states['critical']:
                message = "Warning. Someone is approaching the warlock restricted area. Please be alert."
                self.voice_system.speak(message, priority="danger")
                self.db_manager.save_security_event(
                    event_type="DANGER_APPROACH",
                    distance=distance,
                    severity="MEDIUM",
                    description=f"Danger approach at {distance}cm"
                )
                self.warning_states['danger'] = True
                self.warning_states['critical'] = False
                self.warning_states['monitoring'] = False
                self.warning_states['last_warning_time'] = current_time
                
        elif distance <= MAX_DIST:
            if not self.warning_states['monitoring'] and not self.warning_states['danger'] and not self.warning_states['critical']:
                message = f"Alert. Object detected at {distance} centimeters in the monitoring zone."
                self.voice_system.speak(message, priority="normal")
                self.warning_states['monitoring'] = True
                self.warning_states['last_warning_time'] = current_time
        
        self.warning_states['last_distance'] = distance

    def get_detections(self):
        return self.detections.copy()
    
    def get_average_distance(self):
        valid_dists = [d for d in self.distance_history if 0 < d <= MAX_DIST]
        if valid_dists:
            return sum(valid_dists) // len(valid_dists)
        return 0

    def clear(self):
        self.detections = []
        self.warning_states = {
            'critical': False,
            'danger': False,
            'monitoring': False,
            'last_distance': 0,
            'last_warning_time': 0
        }

    def close(self):
        self.running = False
        if self.ser:
            self.ser.close()


class RadarGUI:
    def __init__(self, reader, db_manager):
        self.reader = reader
        self.db_manager = db_manager
        pygame.init()
        self.screen = pygame.display.set_mode((0, 0), pygame.FULLSCREEN)
        self.info = pygame.display.Info()
        self.WIDTH = self.info.current_w
        self.HEIGHT = self.info.current_h
        pygame.display.set_caption("Warlock Radar Security System - Database Active")
        self.clock = pygame.time.Clock()
        self.fullscreen = True
        
        self.cx = self.WIDTH // 2
        self.cy = self.HEIGHT - 100
        self.radius = min(self.cx, self.cy - 50) - 20
        self.scale = self.radius / MAX_DIST

        self.font = pygame.font.Font(None, 36)
        self.small_font = pygame.font.Font(None, 24)
        self.large_font = pygame.font.Font(None, 48)
        self.title_font = pygame.font.Font(None, 72)

        self.sweep_angle = 0
        self.sweep_dir = 1
        self.warning_log = deque(maxlen=10)
        self.side_panel_width = 300
        self.show_stats = False
        
        self.COLORS = {
            'bg': (0, 0, 0),
            'radar_bg': (5, 15, 5),
            'grid': (40, 40, 40),
            'safe_zone': (0, 255, 0, 40),
            'danger_zone': (255, 165, 0, 30),
            'critical_zone': (255, 0, 0, 50),
            'safe_detection': (0, 255, 0),
            'danger_detection': (255, 165, 0),
            'critical_detection': (255, 0, 0),
            'sweep': (0, 255, 0),
            'text': (200, 200, 200),
            'warning_text': (255, 100, 100)
        }

    def toggle_fullscreen(self):
        self.fullscreen = not self.fullscreen
        if self.fullscreen:
            self.screen = pygame.display.set_mode((0, 0), pygame.FULLSCREEN)
        else:
            self.screen = pygame.display.set_mode((1400, 900), pygame.RESIZABLE)
        self.info = pygame.display.Info()
        self.WIDTH = self.info.current_w if self.fullscreen else self.screen.get_width()
        self.HEIGHT = self.info.current_h if self.fullscreen else self.screen.get_height()
        self.cx = self.WIDTH // 2
        self.cy = self.HEIGHT - 100
        self.radius = min(self.cx, self.cy - 50) - 20
        self.scale = self.radius / MAX_DIST

    def add_warning_log(self, message, warning_type="info"):
        timestamp = time.strftime("%H:%M:%S")
        self.warning_log.appendleft(f"[{timestamp}] {message}")

    def draw_grid(self):
        safe_radius = SAFE_DIST * self.scale
        if safe_radius > 0:
            safe_surface = pygame.Surface((self.radius * 2, self.radius), pygame.SRCALPHA)
            pygame.draw.arc(safe_surface, (0, 255, 0, 40),
                           (0, 0, 2 * self.radius, 2 * self.radius),
                           0, math.pi, int(self.radius))
            self.screen.blit(safe_surface, (self.cx - self.radius, self.cy - self.radius))
        
        for r in range(1, 6):
            rad = int(r * MAX_DIST / 5 * self.scale)
            color = [(0, 100, 0), (40, 80, 40), (60, 60, 40), (80, 50, 40), (100, 40, 40)][r-1]
            pygame.draw.circle(self.screen, color, (self.cx, self.cy), rad, 2)
            
            dist_label = int(r * MAX_DIST / 5)
            label_color = (0, 255, 0) if dist_label <= SAFE_DIST else (255, 165, 0) if dist_label <= DANGER_DIST else (255, 0, 0)
            label = self.small_font.render(f"{dist_label}cm", True, label_color)
            self.screen.blit(label, (self.cx + rad - 25, self.cy - rad - 15))
        
        for a in range(0, 181, 30):
            rad = math.radians(a)
            x = self.cx + math.cos(rad) * self.radius
            y = self.cy - math.sin(rad) * self.radius
            line_color = (80, 80, 80) if a % 90 != 0 else (120, 120, 120)
            pygame.draw.line(self.screen, line_color, (self.cx, self.cy), (x, y), 2)
            
            if a % 90 == 0:
                label = self.small_font.render(f"{a}°", True, (150, 150, 150))
                self.screen.blit(label, (x + 8, y - 15))
        
        pygame.draw.arc(self.screen, (0, 255, 0),
                       (self.cx - self.radius, self.cy - self.radius,
                        2 * self.radius, 2 * self.radius),
                        0, math.pi, 3)
        pygame.draw.circle(self.screen, (255, 255, 255), (self.cx, self.cy), 5)

    def draw_detections(self):
        now = time.time()
        for angle, dist, ts in self.reader.get_detections():
            age = now - ts
            if age > 3.0:
                continue
            
            if dist <= CRITICAL_DIST:
                color = self.COLORS['critical_detection']
                size = 8
                line_width = 3
            elif dist <= DANGER_DIST:
                color = self.COLORS['danger_detection']
                size = 6
                line_width = 2
            else:
                color = self.COLORS['safe_detection']
                size = 5
                line_width = 2
            
            if age > 1.0:
                alpha = max(50, int(255 * (1 - (age - 1) / 2)))
                color = tuple(min(255, c * alpha // 255) for c in color)
            
            rad = math.radians(angle)
            px = dist * self.scale
            x = self.cx + math.cos(rad) * px
            y = self.cy - math.sin(rad) * px
            
            pygame.draw.line(self.screen, color, (self.cx, self.cy), (int(x), int(y)), line_width)
            
            for i in range(3, 0, -1):
                glow_color = tuple(min(255, c * (i * 50)) for c in color)
                pygame.draw.circle(self.screen, glow_color, (int(x), int(y)), size + i)
            pygame.draw.circle(self.screen, color, (int(x), int(y)), size)
            
            if age < 1.0:
                dist_label = self.small_font.render(f"{dist}cm", True, (255, 255, 255))
                self.screen.blit(dist_label, (int(x) + 10, int(y) - 15))

    def draw_sweep(self):
        self.sweep_angle += self.sweep_dir * 2.5
        if self.sweep_angle >= 180:
            self.sweep_angle = 180
            self.sweep_dir = -1
        elif self.sweep_angle <= 0:
            self.sweep_angle = 0
            self.sweep_dir = 1
        
        rad = math.radians(self.sweep_angle)
        endx = self.cx + math.cos(rad) * self.radius
        endy = self.cy - math.sin(rad) * self.radius
        
        for i in range(15):
            offset = i * 2
            x_offset = self.cx + math.cos(rad) * offset
            y_offset = self.cy - math.sin(rad) * offset
            color = (0, 255 - i * 17, 0)
            pygame.draw.line(self.screen, color, (x_offset, y_offset), (endx, endy), 3)
        
        sweep_angle_rad = math.radians(self.sweep_angle)
        for angle_offset in range(-10, 11, 5):
            angle = sweep_angle_rad + math.radians(angle_offset)
            x = self.cx + math.cos(angle) * self.radius
            y = self.cy - math.sin(angle) * self.radius
            pygame.draw.circle(self.screen, (0, 255, 0), (int(x), int(y)), 3)

    def draw_warning_indicators(self):
        latest_dist = self.reader.latest_distance
        intruder_detected = any(dist < DANGER_DIST for _, dist, _ in self.reader.get_detections())
        
        if intruder_detected:
            if int(time.time() * 4) % 2 == 0:
                warning_bar = pygame.Surface((self.WIDTH - self.side_panel_width, 80))
                warning_bar.set_alpha(100)
                warning_bar.fill((255, 0, 0))
                self.screen.blit(warning_bar, (0, 0))
                
                if latest_dist <= CRITICAL_DIST:
                    warning_text = self.large_font.render("⚠ CRITICAL INTRUDER ALERT ⚠", True, (255, 255, 255))
                else:
                    warning_text = self.large_font.render("⚠ INTRUDER DETECTED ⚠", True, (255, 255, 255))
                
                text_x = (self.WIDTH - self.side_panel_width - warning_text.get_width()) // 2
                self.screen.blit(warning_text, (text_x, 20))
                
                if latest_dist > 0:
                    dist_text = self.font.render(f"DISTANCE: {latest_dist} cm", True, (255, 255, 255))
                    dist_x = (self.WIDTH - self.side_panel_width - dist_text.get_width()) // 2
                    self.screen.blit(dist_text, (dist_x, 60))
            
            pygame.draw.rect(self.screen, (255, 0, 0), 
                           (0, 0, self.WIDTH - self.side_panel_width, self.HEIGHT), 5)

    def draw_side_panel(self):
        panel_x = self.WIDTH - self.side_panel_width
        
        panel_surface = pygame.Surface((self.side_panel_width, self.HEIGHT), pygame.SRCALPHA)
        panel_surface.fill((10, 10, 20, 230))
        self.screen.blit(panel_surface, (panel_x, 0))
        
        pygame.draw.line(self.screen, (0, 255, 0), (panel_x, 0), (panel_x, self.HEIGHT), 3)
        
        title = self.title_font.render("WARLOCK", True, (0, 255, 0))
        self.screen.blit(title, (panel_x + 50, 20))
        subtitle = self.small_font.render("SECURITY SYSTEM", True, (100, 255, 100))
        self.screen.blit(subtitle, (panel_x + 35, 70))
        
        # Database status
        db_status = self.small_font.render("💾 DATABASE: ACTIVE", True, (0, 255, 0))
        self.screen.blit(db_status, (panel_x + 20, 100))
        
        y_pos = 130
        voice_color = (0, 255, 0) if self.reader.voice_system.voice_enabled else (100, 100, 100)
        voice_status = "🎤 VOICE: ON" if self.reader.voice_system.voice_enabled else "🔇 VOICE: OFF"
        voice_text = self.font.render(voice_status, True, voice_color)
        self.screen.blit(voice_text, (panel_x + 20, y_pos))
        
        # Statistics button
        y_pos += 50
        stats_text = self.small_font.render("Press S for Statistics", True, (200, 200, 0))
        self.screen.blit(stats_text, (panel_x + 20, y_pos))
        
        y_pos += 50
        avg_dist = self.reader.get_average_distance()
        if avg_dist > 0:
            dist_title = self.small_font.render("CURRENT DISTANCE:", True, (200, 200, 200))
            self.screen.blit(dist_title, (panel_x + 20, y_pos))
            
            if avg_dist <= CRITICAL_DIST:
                dist_color = (255, 0, 0)
                zone_text = "⚠ CRITICAL ZONE"
            elif avg_dist <= DANGER_DIST:
                dist_color = (255, 165, 0)
                zone_text = "⚠ DANGER ZONE"
            elif avg_dist <= SAFE_DIST:
                dist_color = (255, 255, 0)
                zone_text = "⚠ MONITORING ZONE"
            else:
                dist_color = (0, 255, 0)
                zone_text = "✓ SAFE ZONE"
            
            dist_value = self.large_font.render(f"{avg_dist} cm", True, dist_color)
            self.screen.blit(dist_value, (panel_x + 20, y_pos + 30))
            
            zone_label = self.font.render(zone_text, True, dist_color)
            self.screen.blit(zone_label, (panel_x + 30, y_pos + 90))
        
        y_pos += 160
        log_title = self.font.render("WARNING LOG", True, (255, 100, 100))
        self.screen.blit(log_title, (panel_x + 20, y_pos))
        pygame.draw.line(self.screen, (255, 100, 100), 
                        (panel_x + 20, y_pos + 35), (panel_x + self.side_panel_width - 20, y_pos + 35), 2)
        
        y_pos += 50
        for warning in self.warning_log:
            if "CRITICAL" in warning:
                color = (255, 50, 50)
            elif "WARNING" in warning:
                color = (255, 165, 50)
            else:
                color = (200, 200, 200)
            
            if len(warning) > 32:
                warning = warning[:29] + "..."
            
            warn_text = self.small_font.render(warning, True, color)
            self.screen.blit(warn_text, (panel_x + 25, y_pos))
            y_pos += 30
            
            if y_pos > self.HEIGHT - 150:
                break
        
        controls_y = self.HEIGHT - 160
        controls_title = self.small_font.render("CONTROLS:", True, (150, 150, 150))
        self.screen.blit(controls_title, (panel_x + 20, controls_y))
        
        controls = [
            "ESC - Exit",
            "C/R - Clear",
            "V - Toggle voice",
            "S - Show stats",
            "E - Export data",
            "F11 - Fullscreen"
        ]
        
        for i, control in enumerate(controls):
            ctrl_text = self.small_font.render(control, True, (120, 120, 120))
            self.screen.blit(ctrl_text, (panel_x + 20, controls_y + 30 + i * 22))

    def draw_statistics(self):
        """Draw statistics popup"""
        stats = self.db_manager.get_statistics()
        if not stats:
            return
        
        # Create semi-transparent overlay
        overlay = pygame.Surface((self.WIDTH, self.HEIGHT), pygame.SRCALPHA)
        overlay.fill((0, 0, 0, 200))
        self.screen.blit(overlay, (0, 0))
        
        # Stats window
        stats_width = 500
        stats_height = 400
        stats_x = (self.WIDTH - stats_width) // 2
        stats_y = (self.HEIGHT - stats_height) // 2
        
        stats_surface = pygame.Surface((stats_width, stats_height))
        stats_surface.fill((30, 30, 50))
        self.screen.blit(stats_surface, (stats_x, stats_y))
        pygame.draw.rect(self.screen, (0, 255, 0), (stats_x, stats_y, stats_width, stats_height), 3)
        
        # Title
        title = self.font.render("TODAY'S STATISTICS", True, (0, 255, 0))
        self.screen.blit(title, (stats_x + (stats_width - title.get_width()) // 2, stats_y + 20))
        
        # Stats data
        y = stats_y + 80
        stats_data = [
            f"Total Detections: {stats[2]}",
            f"Critical Alerts: {stats[3]}",
            f"Danger Alerts: {stats[4]}",
            f"Monitoring Events: {stats[5]}",
            f"Max Distance: {stats[6]} cm",
            f"Min Distance: {stats[7]} cm",
            f"Average Distance: {stats[8]:.1f} cm"
        ]
        
        for data in stats_data:
            text = self.small_font.render(data, True, (200, 200, 200))
            self.screen.blit(text, (stats_x + 50, y))
            y += 35
        
        # Close instruction
        close_text = self.small_font.render("Press any key to close", True, (150, 150, 150))
        self.screen.blit(close_text, (stats_x + (stats_width - close_text.get_width()) // 2, stats_y + stats_height - 40))
        
        pygame.display.flip()
        
        # Wait for key press
        waiting = True
        while waiting:
            for event in pygame.event.get():
                if event.type == pygame.KEYDOWN:
                    waiting = False
                elif event.type == pygame.QUIT:
                    waiting = False

    def draw_info(self):
        cnt = len(self.reader.get_detections())
        cnt_text = self.small_font.render(f"Active Tracks: {cnt}", True, (0, 255, 255))
        self.screen.blit(cnt_text, (20, self.HEIGHT - 80))
        
        fps = int(self.clock.get_fps())
        fps_text = self.small_font.render(f"FPS: {fps}", True, (100, 100, 100))
        self.screen.blit(fps_text, (20, self.HEIGHT - 50))
        
        radar_title = self.font.render("RADAR VIEW", True, (0, 255, 0))
        self.screen.blit(radar_title, (self.cx - radar_title.get_width() // 2, 20))

    def run(self):
        thread = threading.Thread(target=self.reader.read_loop, daemon=True)
        thread.start()
        
        self.reader.voice_system.speak("Warlock radar security system activated. Database recording active.", priority="normal")
        
        running = True
        while running:
            for event in pygame.event.get():
                if event.type == pygame.QUIT:
                    running = False
                elif event.type == pygame.KEYDOWN:
                    if event.key == pygame.K_ESCAPE:
                        running = False
                    elif event.key in (pygame.K_c, pygame.K_r):
                        self.reader.clear()
                        self.add_warning_log("System: Detections cleared", "info")
                        self.reader.voice_system.speak("Detections cleared", priority="normal")
                    elif event.key == pygame.K_v:
                        voice_enabled = self.reader.voice_system.toggle_voice()
                        self.add_warning_log(f"System: Voice {'ON' if voice_enabled else 'OFF'}", "info")
                    elif event.key == pygame.K_s:
                        self.draw_statistics()
                    elif event.key == pygame.K_e:
                        filename = self.db_manager.export_to_csv()
                        if filename:
                            self.add_warning_log(f"System: Data exported to {filename}", "info")
                            self.reader.voice_system.speak(f"Data exported to {filename}", priority="normal")
                    elif event.key == pygame.K_F11:
                        self.toggle_fullscreen()
            
            latest_dist = self.reader.latest_distance
            if latest_dist > 0 and latest_dist <= MAX_DIST:
                if latest_dist <= CRITICAL_DIST:
                    self.add_warning_log(f"CRITICAL: Intruder at {latest_dist}cm!", "critical")
                elif latest_dist <= DANGER_DIST:
                    self.add_warning_log(f"WARNING: Object at {latest_dist}cm", "danger")
            
            self.screen.fill(self.COLORS['bg'])
            
            radar_rect = pygame.Rect(0, 0, self.WIDTH - self.side_panel_width, self.HEIGHT)
            pygame.draw.rect(self.screen, self.COLORS['radar_bg'], radar_rect)
            
            self.draw_grid()
            self.draw_detections()
            self.draw_sweep()
            self.draw_warning_indicators()
            self.draw_info()
            self.draw_side_panel()
            
            pygame.display.flip()
            self.clock.tick(60)
        
        self.reader.voice_system.speak("Radar system shutting down", priority="normal")
        self.reader.voice_system.stop()
        
        self.reader.close()
        self.db_manager.close()
        pygame.quit()
        sys.exit()


if __name__ == "__main__":
    print("=" * 60)
    print("     WARLOCK RADAR SECURITY SYSTEM")
    print("          WITH DATABASE RECORDING")
    print("=" * 60)
    print(f"📡 Maximum Range: {MAX_DIST}cm (1.5m)")
    print(f"🟢 Safe Zone: {SAFE_DIST}-{MAX_DIST}cm")
    print(f"🟡 Danger Zone: {DANGER_DIST}-{SAFE_DIST}cm")
    print(f"🔴 Critical Zone: 0-{CRITICAL_DIST}cm")
    print(f"💾 Database: {DB_NAME}")
    print("-" * 60)
    print("🎮 CONTROLS:")
    print("  ESC - Exit program")
    print("  C/R - Clear detections")
    print("  V - Toggle voice warnings")
    print("  S - Show statistics")
    print("  E - Export data to CSV")
    print("  F11 - Toggle fullscreen")
    print("-" * 60)
    print("🔊 Voice System: NATURAL FEMALE VOICE")
    print("💾 Database: All detections are automatically saved")
    print("-" * 60)
    
    # Initialize database
    db_manager = DatabaseManager()
    
    # Initialize voice system
    voice_system = AsyncVoiceSystem()
    
    # Initialize radar reader
    reader = RadarReader(voice_system, db_manager)
    
    if not reader.connect():
        print("\n❌ Failed to connect to Arduino!")
        print("Check:")
        print("  1. USB cable connection")
        print(f"  2. Port: {PORT}")
        print("  3. Run: sudo chmod 666 /dev/ttyUSB1")
        print("  4. Or add user to dialout group: sudo usermod -a -G dialout $USER")
        sys.exit(1)
    
    print("\n✅ System ready! Starting radar display...")
    print("🎤 Natural female voice active")
    print("💾 All detections are being saved to database\n")
    
    RadarGUI(reader, db_manager).run()