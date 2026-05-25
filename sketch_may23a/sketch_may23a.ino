#define TRIG_PIN 10
#define ECHO_PIN 11

void setup() {
  Serial.begin(9600);
  pinMode(TRIG_PIN, OUTPUT);
  pinMode(ECHO_PIN, INPUT);
  Serial.println("Arduino ready");  // Test message
}

void loop() {
  digitalWrite(TRIG_PIN, LOW);
  delayMicroseconds(2);
  digitalWrite(TRIG_PIN, HIGH);
  delayMicroseconds(10);
  digitalWrite(TRIG_PIN, LOW);
  
  long duration = pulseIn(ECHO_PIN, HIGH, 30000);
  int distance = duration * 0.034 / 2;
  
  // Filter invalid readings
  if (distance > 200 || distance < 2) distance = 0;
  
  // Send in CSV format
  Serial.print(4 5);
  Serial.print(',');
  Serial.println(distance);
  
  delay(100);  // ← YOU NEED THE 100 HERE!
}