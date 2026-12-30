# Earlier AWS deployment

The previous Elastic Beanstalk walkthrough described an older deployment with a separate admin service. Its hostnames, environment settings and archive instructions are obsolete. The files under `.ebextensions/` remain for historical reference.

Use the [local setup](../README.md#try-the-sample) and [current configuration](ENVIRONMENT_VARIABLES.md) to evaluate this version. The prototype includes a public dashboard endpoint and stores review data locally. Keep it off the public internet.

Avoid packaging a working directory for deployment. It can include database files, reports, audit records and environment secrets.
