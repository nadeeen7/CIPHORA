export interface DoctorAssignment {
  allocated_report_id: number;
  assignment_code: string;
  doctor_id: number;
  doctor_name?: string;
  doctor_department?: string;
  doctor_qualification?: string;
  report_id: number;
  exhibit_id: string;
  evidence_name?: string;
  evidence_type?: string;
  category?: string;
  file_name?: string;
  sha256_hash?: string;
  blockchain_tx_hash?: string;
  blockchain_status?: string;
  crime_id?: number;
  fir_no?: string;
  crime_type?: string;
  case_description?: string;
  date_of_crime?: string;
  venue?: string;
  station_name?: string;
  lab_name?: string;
  hospital_id?: number;
  hospital_name?: string;
  hospital_login_id?: number;
  allocated_date?: string;
  raw_status?: string;
  assignment_status: 'PENDING' | 'ACCEPTED' | 'IN_PROGRESS' | 'COMPLETED' | 'CANCELLED' | string;
  examination_type?: string;
  examination_instructions?: string;
  decline_reason?: string;
  examination_id?: string | null;
  examination_status?: string;
  evidence_reviewed?: boolean;
  evidence_review_confirmed_at?: string | null;
  verification_status?: 'NOT_VERIFIED' | 'VERIFIED' | string;
  verified_at?: string | null;
  report_ref?: string | null;
  report_status?: 'NONE' | 'DRAFT' | 'READY_FOR_REVIEW' | 'FINALIZED' | 'SUBMITTED' | 'ACKNOWLEDGED' | 'CORRECTED_SUBMITTED' | 'RETURNED_FOR_CORRECTION' | string;
  report_version?: number;
  version_history?: any[];
  correction_history?: any[];
  submitted_at?: string | null;
  hospital_review_status?: string;
  hospital_review_comments?: string;
  is_signed?: boolean;
  custody_status?: string;
  current_custodian_id?: number;
  current_custodian_name?: string;
  current_custodian_role?: string;
  current_custodian_facility?: string;
  doctor_has_custody?: boolean;
  pending_transfer_to_doctor?: boolean;
  pending_transfer_code?: string | null;
  evidence_metadata?: {
    condition?: string;
    seal_information?: string;
    storage_details?: string;
    seizure_location?: string;
    collection_date?: string;
    collection_time?: string;
    collection_details?: string;
    collected_by?: string;
    description?: string;
  };
  findings_data?: {
    examination_findings?: string;
    clinical_observations?: string;
    injury_observations?: string;
    test_results?: string;
    supporting_notes?: string;
    examination_limitations?: string;
    conclusions?: string;
  };
  report_doc?: {
    report_ref?: string;
    status?: string;
    version?: number;
    title?: string;
    generated_at?: string;
    finalized_at?: string;
    submitted_at?: string;
    submitted_to_hospital_id?: number;
    submitted_to_hospital_name?: string;
    signature?: {
      is_signed?: boolean;
      algorithm?: string;
      key_id?: string;
      fingerprint?: string;
      signature_hex?: string;
      manifest_sha256?: string;
      signed_at?: string;
      signed_by_name?: string;
    };
    hospital_review?: {
      status?: string;
      reviewed_at?: string;
      reviewed_by?: string;
      comments?: string;
    };
  };
  started_at?: string | null;
  completed_at?: string | null;
}

export function getAssignmentStatusClass(status?: string): string {
  switch ((status || '').toUpperCase()) {
    case 'COMPLETED':
      return 'badge-approved';
    case 'IN_PROGRESS':
    case 'ACCEPTED':
      return 'badge-yellow';
    case 'CANCELLED':
      return 'badge-moved';
    case 'REJECTED':
      return 'badge-rejected';
    default:
      return 'badge-pending';
  }
}

export function getReportStatusClass(status?: string): string {
  switch ((status || '').toUpperCase()) {
    case 'ACKNOWLEDGED':
    case 'SUBMITTED':
    case 'CORRECTED_SUBMITTED':
    case 'FINALIZED':
      return 'badge-approved';
    case 'READY_FOR_REVIEW':
      return 'badge-yellow';
    case 'RETURNED_FOR_CORRECTION':
      return 'badge-rejected';
    case 'DRAFT':
    default:
      return 'badge-pending';
  }
}
