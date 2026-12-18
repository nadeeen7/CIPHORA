export const STANDARD_DEPARTMENTS = [
  'Forensic Medicine',
  'Clinical Forensics',
  'Emergency',
  'Pathology',
  'Radiology',
  'Digital Forensics',
  'Cyber Cell',
  'Admin',
] as const;

export type StandardDepartment = (typeof STANDARD_DEPARTMENTS)[number];

export interface DepartmentItem {
  department_id?: number | null;
  name: string;
  description?: string;
  is_active?: boolean;
}
