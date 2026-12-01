# Inventory: Reliability
pillar_id: reliability
base: https://docs.aws.amazon.com/wellarchitected/latest/framework/
retrieved_at: 2026-11-30T18:15:00Z

## REL01 | Manage service quotas and constraints | rel01.html
- REL01-BP01 | Aware of service quotas and constraints | rel01-bp01.html
- REL01-BP02 | Manage service quotas across accounts and regions | rel01-bp02.html
- REL01-BP03 | Accommodate fixed service quotas and constraints through architecture | rel01-bp03.html
- REL01-BP04 | Monitor and manage quotas | rel01-bp04.html
- REL01-BP05 | Automate quota management | rel01-bp05.html
- REL01-BP06 | Verify that a sufficient gap exists between the current quotas and the maximum usage to accommodate failover | rel01-bp06.html

## REL02 | Plan your network topology | rel02.html
- REL02-BP01 | Use highly available network connectivity for your workload public endpoints | rel02-bp01.html
- REL02-BP02 | Provision redundant connectivity between private networks in the cloud and on-premises environments | rel02-bp02.html

## REL03 | Design your workload service architecture | rel03.html
- REL03-BP01 | Choose how to segment your workload | rel03-bp01.html
- REL03-BP02 | Build services focused on specific business domains and functionality | rel03-bp02.html
- REL03-BP03 | Provide service contracts per API | rel03-bp03.html

## REL04 | Design interactions in a distributed system to prevent failures | rel04.html
- REL04-BP01 | Identify the kind of distributed systems you depend on | rel04-bp01.html
- REL04-BP02 | Implement loosely coupled dependencies | rel04-bp02.html
- REL04-BP03 | Do constant work | rel04-bp03.html
- REL04-BP04 | Make mutating operations idempotent | rel04-bp04.html

## REL05 | Design interactions in a distributed system to mitigate or withstand failures | rel05.html
- REL05-BP01 | Implement graceful degradation to transform applicable hard dependencies into soft dependencies | rel05-bp01.html
- REL05-BP02 | Throttle requests | rel05-bp02.html
- REL05-BP03 | Control and limit retry calls | rel05-bp03.html
- REL05-BP04 | Fail fast and limit queues | rel05-bp04.html
- REL05-BP05 | Set client timeouts | rel05-bp05.html
- REL05-BP06 | Make systems stateless where possible | rel05-bp06.html
- REL05-BP07 | Implement emergency levers | rel05-bp07.html

## REL06 | Monitor workload resources | rel06.html
- REL06-BP01 | Monitor all components for the workload (Generation) | rel06-bp01.html
- REL06-BP02 | Define and calculate metrics (Aggregation) | rel06-bp02.html
- REL06-BP03 | Send notifications with real-time processing and alarming | rel06-bp03.html
- REL06-BP04 | Automate responses to alarms | rel06-bp04.html
- REL06-BP05 | Analyze logs | rel06-bp05.html
- REL06-BP06 | Regularly review monitoring scope and metrics | rel06-bp06.html
- REL06-BP07 | Monitor end-to-end tracing of requests through your system | rel06-bp07.html

## REL07 | Design your workload to adapt to changes in demand | rel07.html
- REL07-BP01 | Use automation when obtaining or scaling resources | rel07-bp01.html
- REL07-BP02 | Obtain resources upon detection of impairment to a workload | rel07-bp02.html
- REL07-BP03 | Obtain resources upon detection that more resources are needed for a workload | rel07-bp03.html
- REL07-BP04 | Load test your workload | rel07-bp04.html

## REL08 | Implement change | rel08.html
- REL08-BP01 | Use runbooks for standard activities such as deployment | rel08-bp01.html
- REL08-BP02 | Integrate functional testing as part of your deployment | rel08-bp02.html
- REL08-BP03 | Integrate resilience testing as part of your deployment | rel08-bp03.html
- REL08-BP04 | Deploy using immutable infrastructure | rel08-bp04.html
- REL08-BP05 | Deploy changes with automation | rel08-bp05.html

## REL09 | Back up data | rel09.html
- REL09-BP01 | Identify and back up all data that needs to be backed up, or reproduce the data from sources | rel09-bp01.html
- REL09-BP02 | Secure and encrypt backups | rel09-bp02.html
- REL09-BP03 | Perform data backup automatically | rel09-bp03.html
- REL09-BP04 | Perform periodic recovery of the data to verify backup integrity and processes | rel09-bp04.html
- REL09-BP05 | Implement cyber resilience for backup data | rel09-bp05.html

## REL10 | Use fault isolation to protect your workload | rel10.html
- REL10-BP01 | Deploy the workload to multiple locations | rel10-bp01.html
- REL10-BP02 | Automate recovery for components constrained to a single location | rel10-bp02.html
- REL10-BP03 | Use bulkhead architectures to limit scope of impact | rel10-bp03.html

## REL11 | Design your workload to withstand component failures | rel11.html
- REL11-BP01 | Monitor all components of the workload to detect failures | rel11-bp01.html
- REL11-BP02 | Fail over to healthy resources | rel11-bp02.html
- REL11-BP03 | Automate healing on all layers | rel11-bp03.html
- REL11-BP04 | Rely on the data plane and not the control plane during recovery | rel11-bp04.html
- REL11-BP05 | Use static stability to prevent bimodal behavior | rel11-bp05.html
- REL11-BP06 | Send notifications when events impact availability | rel11-bp06.html
- REL11-BP07 | Architect your product to meet availability targets and uptime service level agreements (SLAs) | rel11-bp07.html

## REL12 | Test reliability | rel12.html
- REL12-BP01 | Use playbooks to investigate failures | rel12-bp01.html
- REL12-BP02 | Perform post-incident analysis | rel12-bp02.html
- REL12-BP03 | Test scalability and performance requirements | rel12-bp03.html
- REL12-BP04 | Test resilience using chaos engineering | rel12-bp04.html
- REL12-BP05 | Conduct game days regularly | rel12-bp05.html

## REL13 | Plan for Disaster Recovery (DR) | rel13.html
- REL13-BP01 | Define recovery objectives for downtime and data loss | rel13-bp01.html
- REL13-BP02 | Use defined recovery strategies to meet the recovery objectives | rel13-bp02.html
- REL13-BP03 | Test disaster recovery implementation to validate the implementation | rel13-bp03.html
- REL13-BP04 | Manage configuration drift at the DR site or Region | rel13-bp04.html
- REL13-BP05 | Automate recovery | rel13-bp05.html

counts: capabilities 13 · best practices 63
