Test ID	Actual Result	Status	Evidence
TC-01	R1 alert generated for repeated failed logins	PASS	11_week9_full_tests.png
TC-02	No R1 alert below threshold	PASS	11_week9_full_tests.png
TC-03	R1 threshold and time-window boundary tests passed	PASS	11_week9_full_tests.png
TC-04	R2 alert generated after failures followed by success	PASS	11_week9_full_tests.png
TC-05	No R2 alert for insufficient failures	PASS	11_week9_full_tests.png
TC-06	Exact 10-minute boundary triggered R2; outside-window case produced no alert	PASS	11_week9_full_tests.png
TC-07	R3 alert generated for administrative group activity	PASS	11_week9_integration.png
TC-08	Unrelated group activity did not trigger R3	PASS	11_week9_full_tests.png
TC-09	R4 alert generated for repeated successful logins	PASS	11_week9_full_tests.png
TC-10	No R4 alert below threshold	PASS	11_week9_full_tests.png
TC-11	R4 threshold and time-window boundary tests passed	PASS	11_week9_full_tests.png
TC-12	Invalid timestamp handled by parser	PASS	11_week9_full_tests.png
TC-13	Missing required field handled by parser	PASS	11_week9_full_tests.png
TC-14	Blank row and extra CSV value handled	PASS	11_week9_full_tests.png
TC-15	Complete workflow generated and saved four alerts	PASS	12_week9_integration.png
TC-16	17 events processed in 0.002624 seconds	PASS	13_week9_performance.png
TC-17	Two runs produced consistent results	PASS	14_week9_repeatability.png
Execution date: 5 December 2026.