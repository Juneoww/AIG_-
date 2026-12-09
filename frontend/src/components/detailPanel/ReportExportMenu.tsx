import React from 'react';
import { useTranslation } from 'react-i18next';
import { Download } from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '../ui/dropdown-menu';
import { Tooltip, TooltipContent, TooltipTrigger } from '../ui/tooltip';

interface ReportExportMenuProps {
  onExportCompactPdf?: () => void;
  onExportFullPdf: () => void;
  onExportCsv?: () => void;
  onExportHtml?: () => void;
  onExportJson?: () => void;
  tooltip?: string;
}

const ReportExportMenu: React.FC<ReportExportMenuProps> = ({
  onExportCompactPdf,
  onExportFullPdf,
  onExportCsv,
  onExportHtml,
  onExportJson,
  tooltip,
}) => {
  const { t } = useTranslation();
  const label = tooltip || t('redteam.downloadDetailedReport');

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <div>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                aria-label={label}
                className="p-1.5 rounded-md hover:bg-gray-100 transition-colors cursor-pointer"
              >
                <Download className="w-4 h-4 text-gray-500" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {onExportCsv && (
                <DropdownMenuItem onClick={onExportCsv}>
                  {t('redteam.downloadDataCsv')}
                </DropdownMenuItem>
              )}
              {onExportHtml && (
                <DropdownMenuItem onClick={onExportHtml}>
                  {t('redteam.downloadHtmlReport')}
                </DropdownMenuItem>
              )}
              {onExportJson && (
                <DropdownMenuItem onClick={onExportJson}>
                  {t('redteam.downloadDataJson')}
                </DropdownMenuItem>
              )}
              {(onExportCsv || onExportHtml || onExportJson) && <DropdownMenuSeparator />}
              {onExportCompactPdf && (
                <DropdownMenuItem onClick={onExportCompactPdf}>
                  {t('redteam.downloadCompactPdf')}
                </DropdownMenuItem>
              )}
              <DropdownMenuItem onClick={onExportFullPdf}>
                {onExportCompactPdf ? t('redteam.downloadFullPdf') : t('redteam.downloadReport')}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </TooltipTrigger>
      <TooltipContent>
        <p>{label}</p>
      </TooltipContent>
    </Tooltip>
  );
};

export default ReportExportMenu;
