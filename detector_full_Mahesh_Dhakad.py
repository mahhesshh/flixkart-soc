import pandas as pd
import json
import re
from typing import Dict, Any, Tuple

class PIIDetectorRedactor:
    def __init__(self):
        # Patterns for standalone PII
        self.phone_pattern = re.compile(r'\b\d{10}\b')
        self.aadhar_pattern = re.compile(r'\b\d{4}\s?\d{4}\s?\d{4}\b')
        self.passport_pattern = re.compile(r'\b[A-PR-WYa-pr-wy][0-9]{7}\b')
        self.upi_pattern = re.compile(r'\b[\w.-]+@(upi|ybl|axl|okbiz|okicici)\b')

        # Patterns for combinatorial PII components
        self.email_pattern = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
        self.pin_code_pattern = re.compile(r'\b\d{6}\b')

    def detect_standalone_pii(self, value: str) -> bool:
        """Check if value contains standalone PII"""
        if not isinstance(value, str):
            return False

        if (self.phone_pattern.search(value) or 
            self.aadhar_pattern.search(value) or 
            self.passport_pattern.search(value) or 
            self.upi_pattern.search(value)):
            return True

        return False

    def detect_combinatorial_pii(self, record: Dict[str, Any]) -> bool:
        """Check if record contains combinatorial PII"""
        combinatorial_fields = []

        # Check for name (first and last name together)
        if ('name' in record and record['name'] and 
            isinstance(record['name'], str) and 
            len(record['name'].split()) >= 2):
            combinatorial_fields.append('name')

        # Check for email
        if ('email' in record and record['email'] and 
            isinstance(record['email'], str) and 
            self.email_pattern.search(record['email'])):
            combinatorial_fields.append('email')

        # Check for address with pin code
        has_address = 'address' in record and record['address'] and isinstance(record['address'], str)
        has_pin_code = 'pin_code' in record and record['pin_code'] and self.pin_code_pattern.search(str(record['pin_code']))

        if has_address and has_pin_code:
            combinatorial_fields.extend(['address', 'pin_code'])
        elif has_address and 'city' in record and record['city']:
            combinatorial_fields.extend(['address', 'city'])

        # Check for device ID/IP address with user context
        has_device_id = 'device_id' in record and record['device_id']
        has_ip_address = 'ip_address' in record and record['ip_address']
        has_user_context = ('customer_id' in record or 'username' in record or 
                           'name' in record or 'email' in record)

        if (has_device_id or has_ip_address) and has_user_context:
            if has_device_id:
                combinatorial_fields.append('device_id')
            if has_ip_address:
                combinatorial_fields.append('ip_address')

        # Combinatorial PII requires at least 2 fields from list B
        return len(combinatorial_fields) >= 2

    def redact_phone(self, phone: str) -> str:
        """Redact phone number"""
        if not isinstance(phone, str):
            return phone

        phone_digits = re.sub(r'\D', '', phone)
        if len(phone_digits) == 10:
            return phone_digits[:2] + 'XXXXXX' + phone_digits[8:]
        return phone

    def redact_aadhar(self, aadhar: str) -> str:
        """Redact Aadhar number"""
        if not isinstance(aadhar, str):
            return aadhar

        aadhar_digits = re.sub(r'\D', '', aadhar)
        if len(aadhar_digits) == 12:
            return aadhar_digits[:4] + 'XXXX' + aadhar_digits[8:]
        return aadhar

    def redact_passport(self, passport: str) -> str:
        """Redact passport number"""
        if not isinstance(passport, str):
            return passport

        if len(passport) >= 2:
            return passport[0] + 'XXXXXXX'
        return passport

    def redact_upi(self, upi: str) -> str:
        """Redact UPI ID"""
        if not isinstance(upi, str):
            return upi

        if '@' in upi:
            parts = upi.split('@')
            if len(parts[0]) > 2:
                return parts[0][:2] + 'XXX@' + parts[1]
        return upi

    def redact_name(self, name: str) -> str:
        
        if not isinstance(name, str):
            return name

        name_parts = name.split()
        if len(name_parts) >= 2:
            redacted_parts = []
            for part in name_parts:
                if len(part) > 1:
                    redacted_parts.append(part[0] + 'X' * (len(part) - 1))
                else:
                    redacted_parts.append(part)
            return ' '.join(redacted_parts)
        return name

    def redact_email(self, email: str) -> str:
        """Redact email address"""
        if not isinstance(email, str):
            return email

        if '@' in email:
            parts = email.split('@')
            if len(parts[0]) > 2:
                return parts[0][:2] + 'XXX@' + parts[1]
        return email

    def redact_address(self, address: str) -> str:
        """Redact address"""
        if not isinstance(address, str):
            return address

        # Simple redaction - in a real scenario, we might use more sophisticated methods
        if len(address) > 10:
            return address[:5] + 'XXXXX' + address[-5:] if len(address) > 10 else address
        return address

    def process_record(self, record: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        """Process a single record to detect and redact PII"""
        redacted_record = record.copy()
        has_pii = False

        # First check for standalone PII
        for key, value in record.items():
            if value and isinstance(value, str) and self.detect_standalone_pii(value):
                has_pii = True
                # Redact based on type
                if self.phone_pattern.search(value):
                    redacted_record[key] = self.redact_phone(value)
                elif self.aadhar_pattern.search(value):
                    redacted_record[key] = self.redact_aadhar(value)
                elif self.passport_pattern.search(value):
                    redacted_record[key] = self.redact_passport(value)
                elif self.upi_pattern.search(value):
                    redacted_record[key] = self.redact_upi(value)

        # Check for combinatorial PII
        if self.detect_combinatorial_pii(record):
            has_pii = True
            # Redact combinatorial PII fields
            for key in record:
                if key == 'name' and key in record and record[key]:
                    redacted_record[key] = self.redact_name(record[key])
                elif key == 'email' and key in record and record[key]:
                    redacted_record[key] = self.redact_email(record[key])
                elif key == 'address' and key in record and record[key]:
                    redacted_record[key] = self.redact_address(record[key])

        return redacted_record, has_pii

def main():
    import sys

    if len(sys.argv) != 2:
        print("Usage: python detector_Mahesh_Dhakad_name.py input.csv")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = "redacted_output_Mahesh_Dhakad.csv"

    # Read the CSV file
    try:
        df = pd.read_csv(input_file)
    except FileNotFoundError:
        print(f"Error: File {input_file} not found.")
        sys.exit(1)
    except Exception as e:
        print(f"Error reading CSV file: {e}")
        sys.exit(1)

    # Initialize the PII detector/redactor
    pii_processor = PIIDetectorRedactor()

    redacted_data = []
    is_pii_list = []

    # Process each record
    for index, row in df.iterrows():
        try:
            data_json = json.loads(row['data_json'])
        except (json.JSONDecodeError, KeyError):
            print(f"Warning: Invalid JSON in record {row['record_id']}")
            redacted_data.append(row['data_json'])
            is_pii_list.append(False)
            continue

        redacted_record, has_pii = pii_processor.process_record(data_json)
        redacted_data.append(json.dumps(redacted_record))
        is_pii_list.append(has_pii)

    # Create output DataFrame
    output_df = pd.DataFrame({
        'record_id': df['record_id'],
        'redacted_data_json': redacted_data,
        'is_pii': is_pii_list
    })

    # Save to CSV
    output_df.to_csv(output_file, index=False)
    print(f"Processing complete. Output saved to {output_file}")

if __name__ == "__main__":
    main()