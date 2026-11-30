import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { isApiError } from '../../api/client';
import { localizedFieldErrors } from '../../api/fieldErrors';
import { putLocalAccess, type LocalAccess } from '../../api/localAccess';
import { queryKeys } from '../../api/queryKeys';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { Field } from '../../components/Field';
import { Notice } from '../../components/Notice';
import { useLocalAccess } from '../../queries/queries';
import { genericErrorMessage } from '../auth/formError';
import { CheckboxField } from '../profiles/schema/CheckboxField';
import styles from './SystemPage.module.css';

/** SPEC §8.3: let a trusted LAN range reach the UI without signing in. */
export function LocalAccessCard() {
  const { t } = useTranslation();
  const localAccess = useLocalAccess();
  return (
    <Card title={t('localAccess.title')}>
      {localAccess.isPending && <p aria-busy="true">{t('session.loading')}</p>}
      {localAccess.isError && (
        <Notice tone="danger" role="alert">
          {genericErrorMessage(t, localAccess.error)}
        </Notice>
      )}
      {localAccess.data && <LocalAccessForm saved={localAccess.data} />}
    </Card>
  );
}

function LocalAccessForm({ saved }: { saved: LocalAccess }) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const [draft, setDraft] = useState(saved);
  const save = useMutation({
    mutationFn: putLocalAccess,
    onSuccess: (result) => {
      client.setQueryData(queryKeys.localAccess, result);
      setDraft(result);
    },
  });
  const dirty =
    draft.skipLogin !== saved.skipLogin || draft.trustedNetwork !== saved.trustedNetwork;
  const fields = isApiError(save.error) ? localizedFieldErrors(t, save.error) : {};

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    save.mutate(draft);
  };

  return (
    <form className={styles.form} onSubmit={submit}>
      <p className={styles.secondary}>{t('localAccess.description')}</p>
      <CheckboxField
        label={t('localAccess.enable')}
        checked={draft.skipLogin}
        error={fields.skipLogin}
        onChange={(skipLogin) => setDraft({ ...draft, skipLogin })}
      />
      <Field
        label={t('localAccess.network')}
        type="text"
        inputMode="numeric"
        spellCheck={false}
        autoComplete="off"
        value={draft.trustedNetwork}
        hint={t('localAccess.networkHint')}
        error={fields.trustedNetwork}
        onChange={(event) => setDraft({ ...draft, trustedNetwork: event.currentTarget.value })}
      />
      <Notice tone="warning">{t('localAccess.security')}</Notice>
      {save.isError && Object.keys(fields).length === 0 && (
        <Notice tone="danger" role="alert">
          {genericErrorMessage(t, save.error)}
        </Notice>
      )}
      {save.isSuccess && !dirty && (
        <Notice tone="info" role="status">
          {t('localAccess.saved')}
        </Notice>
      )}
      <div className={styles.buttons}>
        <Button type="submit" variant="primary" disabled={!dirty} loading={save.isPending}>
          {t('localAccess.save')}
        </Button>
      </div>
    </form>
  );
}
